"""[6] Dashboard -- a read-only status page showing what Argus is actually
doing: traffic volume, rule/detector trip counts, and recent incidents
with severity, root cause, and recommended action. Runs as a sixth
asyncio task inside the same container/process as the other five stages
-- no new container, no new database, it reads the Redis Streams and
counters the pipeline already writes, plus a light Postgres query for
the traffic chart.

Self-contained by design: system font stack (no CDN), hand-computed SVG
for the chart (no charting library) -- this has to render correctly in
on-prem/air-gapped customer environments with no outbound internet
access from the browser.

Color and mark choices follow the dataviz skill's validated palette
(references/palette.md): the four-step status ramp (good/warning/
serious/critical) for severity, the single sequential blue hue for the
traffic trend (a magnitude-over-time job), 2px lines, ~10% opacity area
fill, hairline gridlines, and a legend-free single-series chart (its own
label already names what's plotted).
"""

import html
import logging
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

import uvicorn
from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from pydantic import BaseModel

import policy
from db import fetch_traffic_buckets, fetch_window
from ml_detector import MIN_SAMPLES as ML_MIN_SAMPLES
from ml_detector import NOVEL_COMBO_BASELINE, ZSCORE_THRESHOLD
from redis_streams import (
    CANDIDATES_STREAM,
    INCIDENTS_STREAM,
    RULE_TRIP_COUNTS_KEY,
    TRAFFIC_STREAM,
    get_redis,
)
from rules import (
    AUTH_FAIL_THRESHOLD,
    AUTH_FAIL_WINDOW,
    IP_ABUSE_THRESHOLD,
    IP_ABUSE_WINDOW,
    LATENCY_MIN_SAMPLES,
    LATENCY_MULTIPLIER,
    RATE_5XX_MIN_SAMPLES,
    RATE_5XX_THRESHOLD,
    RATE_5XX_WINDOW,
)

logger = logging.getLogger("argus.dashboard")

PORT = int(os.environ.get("DASHBOARD_PORT", "8090"))
RECENT_INCIDENTS_LIMIT = 25
SEVERITY_WINDOW_SAMPLE = 500  # how many recent incidents to scan for the 24h severity breakdown
TRAFFIC_WINDOW_MINUTES = 60
TRAFFIC_BUCKET_SECONDS = 120

# Status palette (dataviz skill references/palette.md) -- fixed, never
# themed, mode-invariant. Ordered low -> critical.
SEVERITY_ORDER = ["low", "medium", "high", "critical"]
SEVERITY_COLOR = {
    "low": "#0ca30c",
    "medium": "#fab219",
    "high": "#ec835a",
    "critical": "#d03b3b",
}
SEVERITY_LABEL = {"low": "Low", "medium": "Medium", "high": "High", "critical": "Critical"}

_APP_DIR = Path(__file__).resolve().parent
LOGO_PATH = _APP_DIR / "images" / "argus-logo-header.png"
FAVICON_ICO_PATH = _APP_DIR / "images" / "favicon.ico"
FAVICON_PNG_PATH = _APP_DIR / "images" / "favicon-32.png"
APPLE_TOUCH_ICON_PATH = _APP_DIR / "images" / "favicon-180.png"

app = FastAPI()


# --------------------------------------------------------------- policy --

class CustomRuleIn(BaseModel):
    id: str
    category: str
    field: str
    op: str
    value: str
    window_seconds: int
    threshold: int
    api_id: str | None = None
    enabled: bool = True


class ToggleIn(BaseModel):
    enabled: bool
    reason: str = ""


class BacktestIn(BaseModel):
    field: str
    op: str
    value: str
    window_seconds: int
    threshold: int
    api_id: str | None = None
    hours: int = 24


def _require_admin(token: str | None) -> None:
    if not policy.admin_enabled():
        raise HTTPException(status_code=503, detail="policy editing is disabled -- set POLICY_ADMIN_TOKEN to enable it")
    if not policy.check_admin(token):
        raise HTTPException(status_code=401, detail="missing or invalid admin token")


def _builtin_rules_summary() -> list[dict]:
    return [
        {
            "id": "auth_fail_burst", "category": "security",
            "description": "401/403 responses for one API",
            "threshold": AUTH_FAIL_THRESHOLD, "window_seconds": AUTH_FAIL_WINDOW,
        },
        {
            "id": "error_rate_5xx", "category": "error",
            "description": f"5xx error rate for one API (min {RATE_5XX_MIN_SAMPLES} samples)",
            "threshold": f"{RATE_5XX_THRESHOLD * 100:.0f}%", "window_seconds": RATE_5XX_WINDOW,
        },
        {
            "id": "ip_abuse", "category": "security",
            "description": "requests from one IP against one API",
            "threshold": IP_ABUSE_THRESHOLD, "window_seconds": IP_ABUSE_WINDOW,
        },
        {
            "id": "latency_spike", "category": "traffic",
            "description": f"latency vs. rolling median (min {LATENCY_MIN_SAMPLES} samples)",
            "threshold": f"{LATENCY_MULTIPLIER}x median", "window_seconds": None,
        },
        {
            "id": "latency_zscore", "category": "traffic",
            "description": f"latency z-score vs. EWMA baseline -- ML (min {ML_MIN_SAMPLES} samples)",
            "threshold": f"z >= {ZSCORE_THRESHOLD}", "window_seconds": None,
        },
        {
            "id": "novel_endpoint_combo", "category": "traffic",
            "description": f"unseen (method, path) combo -- ML (after {NOVEL_COMBO_BASELINE}-combo baseline)",
            "threshold": "first sighting", "window_seconds": None,
        },
    ]


# ---------------------------------------------------------------- data --

def _stream_depth(r, stream: str) -> int:
    try:
        return r.xlen(stream)
    except Exception:
        return 0


def _rule_trip_counts(r) -> list:
    counts = r.hgetall(RULE_TRIP_COUNTS_KEY)
    pairs = [(rule, int(n)) for rule, n in counts.items()]
    return sorted(pairs, key=lambda p: p[1], reverse=True)


def _recent_incidents(r, limit: int) -> list:
    entries = r.xrevrange(INCIDENTS_STREAM, count=limit)
    return [{"id": entry_id, **fields} for entry_id, fields in entries]


def _severity_counts_24h(r) -> dict:
    cutoff = datetime.now(timezone.utc) - timedelta(hours=24)
    counts = {s: 0 for s in SEVERITY_ORDER}
    for _entry_id, fields in r.xrevrange(INCIDENTS_STREAM, count=SEVERITY_WINDOW_SAMPLE):
        try:
            ts = datetime.fromisoformat(fields.get("triggered_at", ""))
        except (ValueError, TypeError):
            continue
        if ts < cutoff:
            break  # entries are newest-first; once we're past the window, stop
        severity = fields.get("severity", "low")
        if severity in counts:
            counts[severity] += 1
    return counts


def _traffic_series(minutes: int, bucket_seconds: int) -> list:
    """[(bucket_start: datetime, count: int), ...], oldest first, zero-filled
    for continuity even where Postgres returned no rows for a bucket."""
    since = datetime.now(timezone.utc) - timedelta(minutes=minutes)
    try:
        rows = fetch_traffic_buckets(since, bucket_seconds)
    except Exception:
        logger.exception("traffic chart query failed")
        return []

    by_bucket = {}
    for row in rows:
        bucket_start = row["bucket_start"]
        if bucket_start.tzinfo is None:
            bucket_start = bucket_start.replace(tzinfo=timezone.utc)
        by_bucket[bucket_start] = int(row["count"])

    num_buckets = max(1, (minutes * 60) // bucket_seconds)
    start = since.replace(microsecond=0)
    start -= timedelta(seconds=start.timestamp() % bucket_seconds)
    series = []
    for i in range(num_buckets):
        bucket_start = start + timedelta(seconds=i * bucket_seconds)
        series.append((bucket_start, by_bucket.get(bucket_start, 0)))
    return series


# --------------------------------------------------------------- format --

def _relative_time(iso_str: str) -> str:
    try:
        ts = datetime.fromisoformat(iso_str)
    except (ValueError, TypeError):
        return iso_str or "?"
    seconds = int((datetime.now(timezone.utc) - ts).total_seconds())
    if seconds < 60:
        return f"{seconds}s ago"
    if seconds < 3600:
        return f"{seconds // 60}m ago"
    if seconds < 86400:
        return f"{seconds // 3600}h ago"
    return f"{seconds // 86400}d ago"


def _incident_id(raw_id: str) -> str:
    ts_part = (raw_id or "").split("-", 1)[0]
    return f"INC-{ts_part[-8:]}" if ts_part else "INC-unknown"


# ------------------------------------------------------------- chart svg --

def _render_traffic_chart(series: list) -> str:
    if not series or not any(count for _, count in series):
        return (
            '<div class="chart-empty">No traffic in the last '
            f"{TRAFFIC_WINDOW_MINUTES} minutes yet.</div>"
        )

    width, height = 760, 180
    pad_left, pad_right, pad_top, pad_bottom = 8, 8, 12, 22
    plot_w = width - pad_left - pad_right
    plot_h = height - pad_top - pad_bottom

    counts = [c for _, c in series]
    max_count = max(max(counts), 1)
    y_max = max_count * 1.15

    n = len(series)
    step = plot_w / max(n - 1, 1)

    def xy(i, count):
        x = pad_left + i * step
        y = pad_top + plot_h - (count / y_max) * plot_h
        return x, y

    points = [xy(i, c) for i, (_, c) in enumerate(series)]
    line_path = "M " + " L ".join(f"{x:.1f},{y:.1f}" for x, y in points)
    baseline_y = pad_top + plot_h
    area_path = (
        line_path
        + f" L {points[-1][0]:.1f},{baseline_y:.1f}"
        + f" L {points[0][0]:.1f},{baseline_y:.1f} Z"
    )

    # Three recessive hairline gridlines + baseline.
    gridlines = "".join(
        f'<line class="grid" x1="{pad_left}" x2="{width - pad_right}" '
        f'y1="{pad_top + plot_h * frac:.1f}" y2="{pad_top + plot_h * frac:.1f}"/>'
        for frac in (0.0, 0.5)
    )

    # Sparse hover targets with native tooltips -- one per bucket, wide
    # enough to be an easy hit target without a JS layer.
    hit_w = max(step, 4)
    hovers = []
    for i, ((bucket_start, count), (x, y)) in enumerate(zip(series, points)):
        label = f"{bucket_start.strftime('%H:%M')} — {count} request{'s' if count != 1 else ''}"
        hovers.append(
            f'<rect class="hit" x="{x - hit_w / 2:.1f}" y="{pad_top}" '
            f'width="{hit_w:.1f}" height="{plot_h}"><title>{html.escape(label)}</title></rect>'
        )

    # Endpoint emphasis -- the latest point, per marks-and-anatomy.md.
    last_x, last_y = points[-1]
    endpoint = (
        f'<circle class="endpoint" cx="{last_x:.1f}" cy="{last_y:.1f}" r="4"/>'
    )

    first_label = series[0][0].strftime("%H:%M")
    last_label = series[-1][0].strftime("%H:%M")

    return f"""
    <svg class="traffic-chart" viewBox="0 0 {width} {height}" preserveAspectRatio="none" role="img"
         aria-label="Request volume over the last {TRAFFIC_WINDOW_MINUTES} minutes">
      {gridlines}
      <path class="area" d="{area_path}"/>
      <path class="line" d="{line_path}"/>
      {endpoint}
      {''.join(hovers)}
      <text class="axis-label" x="{pad_left}" y="{height - 6}">{first_label}</text>
      <text class="axis-label" x="{width - pad_right}" y="{height - 6}" text-anchor="end">{last_label}</text>
    </svg>
    """


# -------------------------------------------------------------- fragments --

def _severity_tiles(counts: dict) -> str:
    tiles = []
    for sev in SEVERITY_ORDER:
        color = SEVERITY_COLOR[sev]
        tiles.append(
            f'<div class="tile">'
            f'<div class="tile-label"><span class="dot" style="--dot-color:{color}"></span>'
            f'{SEVERITY_LABEL[sev]} (24h)</div>'
            f'<div class="tile-value">{counts.get(sev, 0)}</div>'
            f"</div>"
        )
    return "".join(tiles)


def _severity_pill(severity: str) -> str:
    color = SEVERITY_COLOR.get(severity, SEVERITY_COLOR["low"])
    label = SEVERITY_LABEL.get(severity, html.escape(severity or "low"))
    return (
        f'<span class="pill"><span class="dot" style="--dot-color:{color}"></span>{label}</span>'
    )


def _incident_rows(incidents: list) -> str:
    if not incidents:
        return (
            '<div class="empty-state">No incidents yet -- either traffic is quiet, '
            "or nothing has tripped a rule or statistical detector.</div>"
        )
    rows = []
    for inc in incidents:
        title = inc.get("title") or inc.get("explanation") or "Untitled incident"
        api = inc.get("api_name") or inc.get("api_id") or "—"
        rule = f"{inc.get('source', '')}/{inc.get('rule', '')}".strip("/") or "—"
        endpoint = f"{inc.get('method', '')} {inc.get('path', '')}".strip() or "—"
        rows.append(f"""
          <details class="incident-row">
            <summary>
              {_severity_pill(inc.get("severity", "low"))}
              <span class="incident-id mono">{html.escape(_incident_id(inc.get("id", "")))}</span>
              <span class="incident-title">{html.escape(title)}</span>
              <span class="incident-meta mono">{html.escape(rule)}</span>
              <span class="incident-meta mono">{html.escape(api)}</span>
              <span class="incident-meta mono incident-endpoint" title="{html.escape(endpoint)}">{html.escape(endpoint)}</span>
              <span class="incident-when">{html.escape(_relative_time(inc.get("triggered_at", "")))}</span>
              <span class="chevron" aria-hidden="true">&#9662;</span>
            </summary>
            <div class="incident-body">
              <div class="field field-explanation">
                <span class="field-label">Explanation</span>
                <p>{html.escape(inc.get("explanation") or "—")}</p>
              </div>
              <div class="field field-cause">
                <span class="field-label">Root cause</span>
                <p>{html.escape(inc.get("root_cause") or "—")}</p>
              </div>
              <div class="field field-action">
                <span class="field-label">Suggested action</span>
                <p>{html.escape(inc.get("recommended_action") or "—")}</p>
              </div>
            </div>
          </details>
        """)
    return "".join(rows)


def _rule_trip_rows(rule_counts: list) -> str:
    if not rule_counts:
        return '<tr><td colspan="2" class="empty">No rules have tripped yet.</td></tr>'
    return "".join(
        f'<tr><td class="mono">{html.escape(rule)}</td><td class="mono num">{count}</td></tr>'
        for rule, count in rule_counts
    )


# ---------------------------------------------------------------- page --

def _render_page(
    traffic_depth: int,
    candidates_depth: int,
    incidents_depth: int,
    severity_counts: dict,
    traffic_series: list,
    rule_counts: list,
    incidents: list,
) -> str:
    total_24h = sum(severity_counts.values())

    return f"""<!doctype html>
<html><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Argus</title>
<link rel="icon" href="/favicon.ico" sizes="any">
<link rel="icon" type="image/png" href="/favicon-32.png" sizes="32x32">
<link rel="apple-touch-icon" href="/apple-touch-icon.png">
<style>
{_CSS}
</style>
</head>
<body>
<div class="scanline"></div>
<div class="wrap">
  <header class="page-header">
    <div class="brand">
      <div class="brand-badge">
        <img src="/logo.png" class="brand-logo" alt="Argus -- Observe. Analyze. Protect.">
      </div>
      <p class="subtitle">AI traffic monitoring for Tyk API Gateway &middot; auto-refreshes every 5s (pauses while an incident is expanded)</p>
    </div>
    <div class="header-actions">
      <a class="btn" href="/policy">Policy</a>
      <button class="theme-toggle" onclick="argusToggleTheme()" aria-label="Toggle color theme">&#9680;</button>
    </div>
  </header>

  <section class="tiles" aria-label="Incidents in the last 24 hours">
    <div class="tile tile-total">
      <div class="tile-label">Incidents (24h)</div>
      <div class="tile-value">{total_24h}</div>
    </div>
    {_severity_tiles(severity_counts)}
  </section>

  <section class="card">
    <h2>Traffic <span class="h2-sub">last {TRAFFIC_WINDOW_MINUTES} minutes, requests per {TRAFFIC_BUCKET_SECONDS // 60}-minute bucket</span></h2>
    {_render_traffic_chart(traffic_series)}
  </section>

  <section class="card">
    <h2>Incidents</h2>
    <div class="incident-list">
      {_incident_rows(incidents)}
    </div>
  </section>

  <div class="grid-2">
    <section class="card">
      <h2>Rule / detector trips</h2>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Rule</th><th class="num-head">Trips</th></tr></thead>
          <tbody>{_rule_trip_rows(rule_counts)}</tbody>
        </table>
      </div>
    </section>

    <section class="card">
      <h2>Pipeline depth</h2>
      <div class="table-wrap">
        <table>
          <tbody>
            <tr><td class="mono">tyk:traffic</td><td class="mono num">{traffic_depth}</td></tr>
            <tr><td class="mono">tyk:candidates</td><td class="mono num">{candidates_depth}</td></tr>
            <tr><td class="mono">tyk:incidents</td><td class="mono num">{incidents_depth}</td></tr>
          </tbody>
        </table>
      </div>
    </section>
  </div>
</div>
<script>
function argusToggleTheme() {{
  const root = document.documentElement;
  const current = root.getAttribute('data-theme')
    || (window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
  root.setAttribute('data-theme', current === 'dark' ? 'light' : 'dark');
}}
setInterval(function() {{
  if (document.querySelector('.incident-row[open]')) return;
  window.location.reload();
}}, 5000);
</script>
</body></html>"""


# --------------------------------------------------------------- routes --

@app.get("/logo.png")
def logo() -> FileResponse:
    return FileResponse(LOGO_PATH, media_type="image/png", headers={"Cache-Control": "public, max-age=86400"})


@app.get("/favicon.ico")
def favicon_ico() -> FileResponse:
    return FileResponse(FAVICON_ICO_PATH, media_type="image/x-icon", headers={"Cache-Control": "public, max-age=86400"})


@app.get("/favicon-32.png")
def favicon_png() -> FileResponse:
    return FileResponse(FAVICON_PNG_PATH, media_type="image/png", headers={"Cache-Control": "public, max-age=86400"})


@app.get("/apple-touch-icon.png")
def apple_touch_icon() -> FileResponse:
    return FileResponse(APPLE_TOUCH_ICON_PATH, media_type="image/png", headers={"Cache-Control": "public, max-age=86400"})


@app.get("/", response_class=HTMLResponse)
def dashboard() -> str:
    r = get_redis()
    return _render_page(
        _stream_depth(r, TRAFFIC_STREAM),
        _stream_depth(r, CANDIDATES_STREAM),
        _stream_depth(r, INCIDENTS_STREAM),
        _severity_counts_24h(r),
        _traffic_series(TRAFFIC_WINDOW_MINUTES, TRAFFIC_BUCKET_SECONDS),
        _rule_trip_counts(r),
        _recent_incidents(r, RECENT_INCIDENTS_LIMIT),
    )


@app.get("/api/incidents")
def api_incidents() -> JSONResponse:
    r = get_redis()
    return JSONResponse(_recent_incidents(r, RECENT_INCIDENTS_LIMIT))


@app.get("/policy", response_class=HTMLResponse)
def policy_page() -> str:
    return _render_policy_page()


@app.get("/api/policy/builtin")
def api_policy_builtin() -> JSONResponse:
    rules = [{**rule, "max_per_hour": policy.MAX_CANDIDATES_PER_RULE_PER_HOUR} for rule in _builtin_rules_summary()]
    return JSONResponse(rules)


@app.get("/api/policy/custom-rules")
def api_policy_list_rules(x_argus_admin_token: str | None = Header(None)) -> JSONResponse:
    _require_admin(x_argus_admin_token)
    r = get_redis()
    return JSONResponse(policy.load_custom_rules(r))


@app.post("/api/policy/custom-rules")
def api_policy_create_rule(
    rule: CustomRuleIn,
    x_argus_admin_token: str | None = Header(None),
    x_argus_admin_name: str | None = Header(None),
) -> JSONResponse:
    _require_admin(x_argus_admin_token)
    rule_dict = rule.model_dump()
    error = policy.validate_rule(rule_dict)
    if error:
        raise HTTPException(status_code=400, detail=error)
    r = get_redis()
    policy.save_custom_rule(r, rule_dict, x_argus_admin_name or "admin")
    return JSONResponse({"ok": True})


@app.delete("/api/policy/custom-rules/{rule_id}")
def api_policy_delete_rule(
    rule_id: str,
    x_argus_admin_token: str | None = Header(None),
    x_argus_admin_name: str | None = Header(None),
) -> JSONResponse:
    _require_admin(x_argus_admin_token)
    r = get_redis()
    policy.delete_custom_rule(r, rule_id, x_argus_admin_name or "admin")
    return JSONResponse({"ok": True})


@app.post("/api/policy/custom-rules/{rule_id}/toggle")
def api_policy_toggle_rule(
    rule_id: str,
    body: ToggleIn,
    x_argus_admin_token: str | None = Header(None),
    x_argus_admin_name: str | None = Header(None),
) -> JSONResponse:
    _require_admin(x_argus_admin_token)
    r = get_redis()
    if not policy.set_rule_enabled(r, rule_id, body.enabled, x_argus_admin_name or "admin", body.reason):
        raise HTTPException(status_code=404, detail="rule not found")
    return JSONResponse({"ok": True})


@app.post("/api/policy/backtest")
def api_policy_backtest(body: BacktestIn, x_argus_admin_token: str | None = Header(None)) -> JSONResponse:
    _require_admin(x_argus_admin_token)
    probe = body.model_dump()
    error = policy.validate_rule({**probe, "id": "backtest", "category": "traffic"})
    if error:
        raise HTTPException(status_code=400, detail=error)
    hours = max(1, min(body.hours, 72))
    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    try:
        rows = fetch_window(since)
    except Exception:
        logger.exception("policy backtest query failed")
        raise HTTPException(status_code=502, detail="failed to query traffic history")
    result = policy.backtest_rule(probe, rows)
    result["sample_window_hours"] = hours
    return JSONResponse(result)


@app.get("/api/policy/audit")
def api_policy_audit(x_argus_admin_token: str | None = Header(None)) -> JSONResponse:
    _require_admin(x_argus_admin_token)
    r = get_redis()
    return JSONResponse(policy.get_audit_log(r))


async def run() -> None:
    logger.info("dashboard started on :%d", PORT)
    config = uvicorn.Config(app, host="0.0.0.0", port=PORT, log_level="warning")
    server = uvicorn.Server(config)
    await server.serve()


# ------------------------------------------------------------------ css --
# Tokens follow the dataviz skill's validated palette (references/palette.md):
# chart chrome/ink, the sequential blue hue (traffic chart), and the fixed
# status ramp (severity). Both light and dark are selected, not an
# automatic flip -- dark values are declared under both the OS media query
# and the data-theme toggle scope, with the toggle winning either way.
_CSS = """
  :root {
    color-scheme: light;
    --surface:        #fcfcfb;
    --surface-2:      #f9f9f7;
    --panel:          #ffffff;
    --border:         rgba(11,11,11,0.10);
    --text-primary:   #0b0b0b;
    --text-secondary: #52514e;
    --text-muted:     #898781;
    --grid:           #e1e0d9;
    --sequential:     #2a78d6;
    --sequential-fill: rgba(42,120,214,0.10);

    /* -- brand accent, sampled from the Argus logo -- mode-invariant, chrome/decoration only,
       never used where it would carry semantic meaning (severity, chart data stay untouched) -- */
    --brand:          #c8fb0a;
    --brand-dim:       rgba(200,251,10,0.14);
    --brand-glow:      rgba(200,251,10,0.45);
  }
  @media (prefers-color-scheme: dark) {
    :root:where(:not([data-theme="light"])) {
      color-scheme: dark;
      --surface:        #0d0d0d;
      --surface-2:      #131313;
      --panel:          #1a1a19;
      --border:         rgba(255,255,255,0.10);
      --text-primary:   #ffffff;
      --text-secondary: #c3c2b7;
      --text-muted:     #898781;
      --grid:           #2c2c2a;
      --sequential:     #3987e5;
      --sequential-fill: rgba(57,135,229,0.14);
    }
  }
  :root[data-theme="dark"] {
    color-scheme: dark;
    --surface:        #0d0d0d;
    --surface-2:      #131313;
    --panel:          #1a1a19;
    --border:         rgba(255,255,255,0.10);
    --text-primary:   #ffffff;
    --text-secondary: #c3c2b7;
    --text-muted:     #898781;
    --grid:           #2c2c2a;
    --sequential:     #3987e5;
    --sequential-fill: rgba(57,135,229,0.14);
  }

  * { box-sizing: border-box; }
  body {
    margin: 0;
    background: var(--surface-2);
    color: var(--text-primary);
    font-family: system-ui, -apple-system, "Segoe UI", sans-serif;
    -webkit-font-smoothing: antialiased;
  }
  .wrap { max-width: 1120px; margin: 0 auto; padding: 0 1.25rem 4rem; }

  /* -- signature top scanline, echoes the logo's targeting-eye motif -- */
  .scanline {
    height: 3px; width: 100%;
    background: linear-gradient(90deg, transparent, var(--brand) 50%, transparent);
    box-shadow: 0 0 12px var(--brand-glow);
    margin-bottom: 1.75rem;
  }

  .page-header {
    display: flex; align-items: center; justify-content: space-between;
    margin: 1.5rem 0 1.75rem;
  }
  .brand { display: flex; align-items: center; gap: 1rem; flex-wrap: wrap; }
  .brand-badge {
    background: #050505; border-radius: 10px; padding: 0.4rem 0.9rem;
    border: 1px solid var(--brand-dim);
    box-shadow: 0 0 0 1px rgba(0,0,0,0.4), 0 0 20px var(--brand-glow);
    line-height: 0;
  }
  .brand-logo { height: 40px; width: auto; display: block; }
  .subtitle { color: var(--text-muted); font-size: 0.85rem; margin: 0; }
  .header-actions { display: flex; align-items: center; gap: 0.6rem; }
  .btn {
    background: var(--panel); border: 1px solid var(--border); border-radius: 8px;
    color: var(--text-primary); padding: 0.45rem 0.9rem; font-size: 0.8rem; font-weight: 600;
    cursor: pointer; text-decoration: none; display: inline-block;
    transition: border-color 0.15s ease, box-shadow 0.15s ease, color 0.15s ease;
  }
  .btn:hover { color: var(--text-primary); border-color: var(--brand); box-shadow: 0 0 10px var(--brand-dim); }
  .btn-primary { background: var(--brand); border-color: var(--brand); color: #0b0b0b; }
  .btn-primary:hover { box-shadow: 0 0 12px var(--brand-glow); }
  .btn-danger { color: #d03b3b; }
  .btn-danger:hover { border-color: #d03b3b; box-shadow: 0 0 8px rgba(208,59,59,0.2); }
  .theme-toggle {
    background: var(--panel); border: 1px solid var(--border); border-radius: 8px;
    width: 2.25rem; height: 2.25rem; font-size: 1rem; cursor: pointer; color: var(--text-secondary);
    transition: border-color 0.15s ease, box-shadow 0.15s ease, color 0.15s ease;
  }
  .theme-toggle:hover {
    color: var(--text-primary); border-color: var(--brand); box-shadow: 0 0 10px var(--brand-dim);
  }

  @media (max-width: 560px) {
    .page-header { flex-direction: column; align-items: flex-start; gap: 1rem; }
  }

  .tiles { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 0.85rem; margin-bottom: 1.5rem; }
  .tile {
    background: var(--panel); border: 1px solid var(--border); border-radius: 10px;
    padding: 0.95rem 1.1rem;
  }
  .tile-total { border-color: var(--brand); box-shadow: 0 0 0 1px var(--brand-dim), 0 0 18px var(--brand-dim); }
  .tile-label {
    font-size: 0.72rem; color: var(--text-muted); text-transform: uppercase;
    letter-spacing: 0.05em; display: flex; align-items: center; gap: 0.4rem;
  }
  .tile-value {
    font-size: 1.9rem; font-weight: 600; margin-top: 0.15rem;
    font-variant-numeric: proportional-nums;
  }

  .card {
    background: var(--panel); border: 1px solid var(--border); border-radius: 12px;
    padding: 1.25rem 1.35rem; margin-bottom: 1.25rem;
  }
  h2 {
    font-size: 0.8rem; font-weight: 700; text-transform: uppercase; letter-spacing: 0.05em;
    color: var(--text-secondary); margin: 0 0 0.9rem;
  }
  .h2-sub { font-weight: 400; text-transform: none; letter-spacing: normal; color: var(--text-muted); font-size: 0.78rem; }

  .grid-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 1.25rem; }
  @media (max-width: 720px) { .grid-2 { grid-template-columns: 1fr; } }

  /* -- severity dot + pill: color never carries meaning alone, label always present -- */
  .dot {
    display: inline-block; width: 8px; height: 8px; border-radius: 50%;
    background: var(--dot-color); flex-shrink: 0;
  }
  .pill {
    display: inline-flex; align-items: center; gap: 0.4rem;
    background: var(--surface-2); border: 1px solid var(--border); border-radius: 999px;
    padding: 0.2rem 0.65rem 0.2rem 0.5rem; font-size: 0.76rem; font-weight: 600;
    color: var(--text-primary); white-space: nowrap;
  }

  /* -- traffic chart -- */
  .traffic-chart { width: 100%; height: 180px; display: block; }
  .traffic-chart .grid { stroke: var(--grid); stroke-width: 1; }
  .traffic-chart .area { fill: var(--sequential-fill); stroke: none; }
  .traffic-chart .line { fill: none; stroke: var(--sequential); stroke-width: 2; stroke-linejoin: round; stroke-linecap: round; }
  .traffic-chart .endpoint { fill: var(--sequential); stroke: var(--panel); stroke-width: 2; }
  .traffic-chart .hit { fill: transparent; cursor: crosshair; }
  .traffic-chart .axis-label { fill: var(--text-muted); font-size: 9px; font-family: system-ui, sans-serif; }
  .chart-empty { color: var(--text-muted); font-size: 0.85rem; padding: 2.5rem 0; text-align: center; }

  /* -- incident rows: horizontal, click a row to expand full detail -- */
  .incident-list { display: flex; flex-direction: column; gap: 0.5rem; }
  .incident-row {
    border: 1px solid var(--border); border-radius: 10px; background: var(--surface);
    overflow: hidden;
  }
  .incident-row > summary {
    display: flex; align-items: center; gap: 0.75rem;
    padding: 0.7rem 1rem; cursor: pointer; list-style: none; font-size: 0.82rem;
  }
  .incident-row > summary::-webkit-details-marker { display: none; }
  .incident-row > summary::marker { content: ""; }
  .incident-row > summary:hover { background: var(--surface-2); box-shadow: inset 3px 0 0 var(--brand); }
  .incident-row[open] { border-color: var(--brand-dim); }
  .incident-id { color: var(--text-muted); font-size: 0.72rem; flex-shrink: 0; }
  .incident-title {
    flex: 1 1 auto; min-width: 0; font-weight: 600; color: var(--text-primary);
    white-space: nowrap; overflow: hidden; text-overflow: ellipsis;
  }
  .incident-meta { color: var(--text-muted); font-size: 0.74rem; flex-shrink: 0; white-space: nowrap; }
  .incident-endpoint { max-width: 220px; overflow: hidden; text-overflow: ellipsis; }
  .incident-when { font-size: 0.72rem; color: var(--text-muted); white-space: nowrap; flex-shrink: 0; }
  .chevron { color: var(--text-muted); font-size: 0.7rem; flex-shrink: 0; transition: transform 0.15s ease; }
  .incident-row[open] .chevron { transform: rotate(180deg); }
  .incident-row[open] > summary { border-bottom: 1px solid var(--border); }
  .incident-body {
    display: grid; grid-template-columns: repeat(3, 1fr); gap: 0.75rem;
    padding: 0.9rem; background: var(--surface-2);
  }
  .field {
    background: var(--panel); border: 1px solid var(--border); border-left: 3px solid var(--field-accent);
    border-radius: 8px; padding: 0.7rem 0.85rem;
  }
  .field-explanation { --field-accent: var(--sequential); }
  .field-cause { --field-accent: #fab219; }
  .field-action { --field-accent: #0ca30c; }
  .field-label {
    display: flex; align-items: center; gap: 0.4rem;
    font-size: 0.66rem; font-weight: 700; color: var(--field-accent);
    text-transform: uppercase; letter-spacing: 0.05em; margin-bottom: 0.35rem;
  }
  .field-label::before {
    content: ""; display: inline-block; width: 7px; height: 7px; border-radius: 50%;
    background: var(--field-accent); flex-shrink: 0;
  }
  .field p { margin: 0; font-size: 0.82rem; color: var(--text-primary); line-height: 1.55; }
  .empty-state { color: var(--text-muted); font-size: 0.85rem; padding: 1.5rem 0; text-align: center; }

  @media (max-width: 900px) {
    .incident-body { grid-template-columns: 1fr; }
  }

  @media (max-width: 720px) {
    .incident-row > summary { flex-wrap: wrap; }
    .incident-title { flex-basis: 100%; order: 1; white-space: normal; }
  }

  .table-wrap { overflow-x: auto; }
  table { width: 100%; border-collapse: collapse; font-size: 0.82rem; }
  th {
    text-align: left; color: var(--text-muted); font-weight: 600; padding: 0.4rem 0.6rem;
    border-bottom: 1px solid var(--border); font-size: 0.68rem; text-transform: uppercase;
    letter-spacing: 0.04em; white-space: nowrap;
  }
  .num-head { text-align: right; }
  td { padding: 0.45rem 0.6rem; border-bottom: 1px solid var(--border); vertical-align: top; }
  td.mono { font-family: ui-monospace, "SF Mono", Consolas, monospace; font-size: 0.78rem; }
  td.num { text-align: right; font-variant-numeric: tabular-nums; }
  td.empty { color: var(--text-muted); text-align: center; padding: 1.2rem; }
"""

# ------------------------------------------------------- /policy page --
# Built as a plain (non-f) string template + a placeholder .replace(), not
# an f-string -- the page needs zero server-side data (everything is
# fetched client-side via the /api/policy/* routes above, gated on the
# admin token), and the JS below is dense with literal { } that would
# otherwise all need doubling inside an f-string.

_POLICY_NAV = '<p class="policy-nav"><a href="/">&larr; Dashboard</a></p>'

_POLICY_CSS = """
  .policy-nav { margin: 0.5rem 0 1.25rem; }
  .policy-nav a { color: var(--text-muted); font-size: 0.82rem; text-decoration: none; }
  .policy-nav a:hover { color: var(--brand); }

  .field-row { display: flex; gap: 0.6rem; flex-wrap: wrap; align-items: flex-end; margin-bottom: 0.85rem; }
  .field-row label { display: flex; flex-direction: column; gap: 0.3rem; font-size: 0.7rem; color: var(--text-muted); }
  input, select {
    background: var(--panel); border: 1px solid var(--border); border-radius: 6px;
    color: var(--text-primary); padding: 0.4rem 0.55rem; font-size: 0.82rem; font-family: inherit;
  }
  input:focus, select:focus { outline: none; border-color: var(--brand); box-shadow: 0 0 0 2px var(--brand-dim); }
  .status-line { font-size: 0.78rem; color: var(--text-muted); margin-left: 0.25rem; }
  #add-form { margin-top: 1rem; padding-top: 1rem; border-top: 1px solid var(--border); }
  #backtest-result { font-size: 0.78rem; color: var(--text-secondary); margin-left: 0.5rem; }
  .disabled-reason { color: var(--text-muted); font-size: 0.7rem; margin-top: 0.2rem; }
  .gated { opacity: 0.45; pointer-events: none; }
"""

_POLICY_FIELD_OPTIONS = "".join(f'<option value="{f}">{html.escape(f)}</option>' for f in policy.ALLOWED_FIELDS)
_POLICY_OP_OPTIONS = "".join(f'<option value="{op}">{html.escape(op)}</option>' for op in policy.ALLOWED_OPS)
_POLICY_CATEGORY_OPTIONS = "".join(f'<option value="{c}">{html.escape(c)}</option>' for c in policy.ALLOWED_CATEGORIES)

_POLICY_JS = """
const TOKEN_KEY = 'argusAdminToken';
const NAME_KEY = 'argusAdminName';

function adminHeaders(json) {
  const h = {
    'X-Argus-Admin-Token': localStorage.getItem(TOKEN_KEY) || '',
    'X-Argus-Admin-Name': localStorage.getItem(NAME_KEY) || '',
  };
  if (json) h['Content-Type'] = 'application/json';
  return h;
}

function saveAdmin() {
  localStorage.setItem(TOKEN_KEY, document.getElementById('admin-token').value.trim());
  localStorage.setItem(NAME_KEY, document.getElementById('admin-name').value.trim());
  loadCustom();
  loadAudit();
}

async function loadBuiltin() {
  const res = await fetch('/api/policy/builtin');
  const rows = await res.json();
  document.querySelector('#builtin-table tbody').innerHTML = rows.map(r => `
    <tr>
      <td class="mono">${r.id}</td>
      <td>${r.category}</td>
      <td>${r.description}</td>
      <td class="mono num">${r.threshold}</td>
      <td class="mono num">${r.window_seconds ?? '—'}</td>
      <td class="mono num">${r.max_per_hour}/hr</td>
    </tr>`).join('');
}

function gate(connected) {
  document.getElementById('custom-body').classList.toggle('gated', !connected);
  document.getElementById('audit-body').classList.toggle('gated', !connected);
}

async function loadCustom() {
  const status = document.getElementById('admin-status');
  const res = await fetch('/api/policy/custom-rules', {headers: adminHeaders(false)});
  if (res.status === 503) { status.textContent = 'Policy editing is disabled -- set POLICY_ADMIN_TOKEN server-side.'; gate(false); return; }
  if (res.status === 401) { status.textContent = 'Enter the admin token to view or edit custom rules.'; gate(false); return; }
  status.textContent = 'Connected as ' + (localStorage.getItem(NAME_KEY) || 'admin') + '.';
  gate(true);
  const rows = await res.json();
  document.querySelector('#custom-table tbody').innerHTML = rows.length ? rows.map(customRow).join('') :
    '<tr><td colspan="7" class="empty">No custom rules yet -- add one below.</td></tr>';
}

function customRow(r) {
  const reason = r.enabled ? '' : `<div class="disabled-reason">${r.disabled_reason || ''}</div>`;
  const dot = r.enabled ? '#0ca30c' : '#d03b3b';
  const label = r.enabled ? 'Enabled' : 'Disabled';
  return `<tr>
    <td class="mono">${r.id}</td>
    <td>${r.category}</td>
    <td class="mono">${r.field} ${r.op} ${r.value}${r.api_id ? ' (api: ' + r.api_id + ')' : ''}</td>
    <td class="mono num">${r.threshold}</td>
    <td class="mono num">${r.window_seconds}s</td>
    <td><span class="pill"><span class="dot" style="--dot-color:${dot}"></span>${label}</span>${reason}</td>
    <td>
      <button class="btn" onclick="toggleRule('${r.id}', ${!r.enabled})">${r.enabled ? 'Disable' : 'Enable'}</button>
      <button class="btn btn-danger" onclick="deleteRule('${r.id}')">Delete</button>
    </td>
  </tr>`;
}

async function toggleRule(id, enabled) {
  await fetch(`/api/policy/custom-rules/${encodeURIComponent(id)}/toggle`, {
    method: 'POST', headers: adminHeaders(true),
    body: JSON.stringify({enabled: enabled, reason: enabled ? '' : 'manually disabled from policy page'}),
  });
  loadCustom();
}

async function deleteRule(id) {
  if (!confirm('Delete custom rule "' + id + '"?')) return;
  await fetch(`/api/policy/custom-rules/${encodeURIComponent(id)}`, {method: 'DELETE', headers: adminHeaders(false)});
  loadCustom();
}

function formValue() {
  return {
    id: document.getElementById('f-id').value.trim(),
    category: document.getElementById('f-category').value,
    field: document.getElementById('f-field').value,
    op: document.getElementById('f-op').value,
    value: document.getElementById('f-value').value.trim(),
    window_seconds: parseInt(document.getElementById('f-window').value, 10),
    threshold: parseInt(document.getElementById('f-threshold').value, 10),
    api_id: document.getElementById('f-api-id').value.trim() || null,
  };
}

async function backtest() {
  const body = formValue();
  delete body.id;
  body.hours = 24;
  const out = document.getElementById('backtest-result');
  out.textContent = 'Running...';
  const res = await fetch('/api/policy/backtest', {method: 'POST', headers: adminHeaders(true), body: JSON.stringify(body)});
  const data = await res.json();
  if (!res.ok) { out.textContent = 'Error: ' + data.detail; return; }
  out.textContent = `Last ${data.sample_window_hours}h: ${data.matched_events} matching events, would have tripped ${data.would_have_tripped} time(s).`;
}

async function saveRule() {
  const body = formValue();
  const res = await fetch('/api/policy/custom-rules', {method: 'POST', headers: adminHeaders(true), body: JSON.stringify(body)});
  const data = await res.json();
  if (!res.ok) { alert('Error: ' + data.detail); return; }
  document.getElementById('add-form').hidden = true;
  document.getElementById('backtest-result').textContent = '';
  loadCustom();
}

function toggleAddForm() {
  const form = document.getElementById('add-form');
  form.hidden = !form.hidden;
}

async function loadAudit() {
  const res = await fetch('/api/policy/audit', {headers: adminHeaders(false)});
  if (!res.ok) { document.querySelector('#audit-table tbody').innerHTML = ''; return; }
  const rows = await res.json();
  document.querySelector('#audit-table tbody').innerHTML = rows.length ? rows.map(a => `
    <tr>
      <td class="mono">${new Date(a.at).toLocaleString()}</td>
      <td>${a.action}</td>
      <td class="mono">${a.rule_id}</td>
      <td>${a.actor}</td>
    </tr>`).join('') : '<tr><td colspan="4" class="empty">No policy changes yet.</td></tr>';
}

document.getElementById('admin-token').value = localStorage.getItem(TOKEN_KEY) || '';
document.getElementById('admin-name').value = localStorage.getItem(NAME_KEY) || '';
loadBuiltin();
loadCustom();
loadAudit();
"""

_POLICY_PAGE = """<!doctype html>
<html><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Argus -- Policy</title>
<link rel="icon" href="/favicon.ico" sizes="any">
<link rel="icon" type="image/png" href="/favicon-32.png" sizes="32x32">
<link rel="apple-touch-icon" href="/apple-touch-icon.png">
<style>
__CSS__
</style>
</head>
<body>
<div class="scanline"></div>
<div class="wrap">
  <header class="page-header">
    <div class="brand">
      <div class="brand-badge">
        <img src="/logo.png" class="brand-logo" alt="Argus -- Observe. Analyze. Protect.">
      </div>
      <p class="subtitle">Detection policy -- built-in rule reference, custom rules, and the change audit log</p>
    </div>
    <button class="theme-toggle" onclick="argusToggleTheme()" aria-label="Toggle color theme">&#9680;</button>
  </header>
  __NAV__

  <section class="card">
    <h2>Admin access</h2>
    <div class="field-row">
      <label>Admin token<input id="admin-token" type="password" placeholder="POLICY_ADMIN_TOKEN"></label>
      <label>Your name<input id="admin-name" type="text" placeholder="for the audit log"></label>
      <button class="btn btn-primary" onclick="saveAdmin()">Connect</button>
      <span id="admin-status" class="status-line">Enter the admin token to view or edit custom rules.</span>
    </div>
  </section>

  <section class="card">
    <h2>Built-in rules <span class="h2-sub">fixed detection logic, tunable via env vars -- see argus/README.md</span></h2>
    <div class="table-wrap">
      <table id="builtin-table">
        <thead><tr><th>Rule</th><th>Category</th><th>Matches</th><th class="num-head">Threshold</th><th class="num-head">Window (s)</th><th class="num-head">LLM cap</th></tr></thead>
        <tbody></tbody>
      </table>
    </div>
  </section>

  <section class="card" id="custom-body">
    <h2>Custom rules <span class="h2-sub">your own thresholds, same shape as the built-ins above</span></h2>
    <div class="table-wrap">
      <table id="custom-table">
        <thead><tr><th>Rule</th><th>Category</th><th>Matches</th><th class="num-head">Threshold</th><th class="num-head">Window</th><th>Status</th><th></th></tr></thead>
        <tbody></tbody>
      </table>
    </div>
    <p><button class="btn" onclick="toggleAddForm()">+ Add custom rule</button></p>
    <div id="add-form" hidden>
      <div class="field-row">
        <label>Rule ID<input id="f-id" type="text" placeholder="refund_spike"></label>
        <label>Category<select id="f-category">__CATEGORY_OPTIONS__</select></label>
        <label>Field<select id="f-field">__FIELD_OPTIONS__</select></label>
        <label>Operator<select id="f-op">__OP_OPTIONS__</select></label>
        <label>Value<input id="f-value" type="text" placeholder="/orders/refund"></label>
      </div>
      <div class="field-row">
        <label>Window (seconds)<input id="f-window" type="number" value="300" min="10" max="3600"></label>
        <label>Threshold<input id="f-threshold" type="number" value="20" min="1" max="10000"></label>
        <label>API ID (optional)<input id="f-api-id" type="text" placeholder="any API if blank"></label>
        <button class="btn" onclick="backtest()">Test against last 24h</button>
        <span id="backtest-result"></span>
      </div>
      <button class="btn btn-primary" onclick="saveRule()">Save rule</button>
    </div>
  </section>

  <section class="card" id="audit-body">
    <h2>Audit log <span class="h2-sub">last 50 changes to custom rules, including auto-disables</span></h2>
    <div class="table-wrap">
      <table id="audit-table">
        <thead><tr><th>When</th><th>Action</th><th>Rule</th><th>Actor</th></tr></thead>
        <tbody></tbody>
      </table>
    </div>
  </section>
</div>
<script>
function argusToggleTheme() {
  const root = document.documentElement;
  const current = root.getAttribute('data-theme')
    || (window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
  root.setAttribute('data-theme', current === 'dark' ? 'light' : 'dark');
}
__JS__
</script>
</body></html>"""


def _render_policy_page() -> str:
    return (
        _POLICY_PAGE
        .replace("__CSS__", _CSS + _POLICY_CSS)
        .replace("__NAV__", _POLICY_NAV)
        .replace("__CATEGORY_OPTIONS__", _POLICY_CATEGORY_OPTIONS)
        .replace("__FIELD_OPTIONS__", _POLICY_FIELD_OPTIONS)
        .replace("__OP_OPTIONS__", _POLICY_OP_OPTIONS)
        .replace("__JS__", _POLICY_JS)
    )
