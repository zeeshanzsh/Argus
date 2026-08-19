"""[2] Rule Engine -- consumes the traffic stream, maintains simple
Redis-backed rolling windows per API, and evaluates fixed threshold rules.
Fires a candidate onto `tyk:candidates` only when a rule actually trips --
this (together with the ML detector) is what gates traffic away from the
LLM, so ordinary traffic never triggers a Claude call.

All thresholds are env-var tunable -- see argus/README.md for the full
list and defaults.
"""

import asyncio
import json
import logging
import os
import statistics
import time
from datetime import datetime, timezone

import redis

import policy
from redis_streams import (
    CANDIDATES_STREAM,
    CANDIDATES_STREAM_MAXLEN,
    RULE_TRIP_COUNTS_KEY,
    TRAFFIC_STREAM,
    ensure_group,
    get_redis,
)

logger = logging.getLogger("argus.rules")

GROUP = "rules"
CONSUMER = "rules-1"

AUTH_FAIL_THRESHOLD = int(os.environ.get("RULE_AUTH_FAIL_THRESHOLD", "5"))
AUTH_FAIL_WINDOW = int(os.environ.get("RULE_AUTH_FAIL_WINDOW_SECONDS", "60"))

RATE_5XX_THRESHOLD = float(os.environ.get("RULE_5XX_RATE_THRESHOLD", "0.2"))
RATE_5XX_WINDOW = int(os.environ.get("RULE_5XX_WINDOW_SECONDS", "60"))
RATE_5XX_MIN_SAMPLES = int(os.environ.get("RULE_5XX_MIN_SAMPLES", "5"))

IP_ABUSE_THRESHOLD = int(os.environ.get("RULE_IP_ABUSE_THRESHOLD", "50"))
IP_ABUSE_WINDOW = int(os.environ.get("RULE_IP_ABUSE_WINDOW_SECONDS", "60"))

LATENCY_MULTIPLIER = float(os.environ.get("RULE_LATENCY_MULTIPLIER", "5"))
LATENCY_MIN_SAMPLES = int(os.environ.get("RULE_LATENCY_MIN_SAMPLES", "10"))
LATENCY_SAMPLE_SIZE = 200

# Compliance: fire when an API has sustained traffic with zero auth failures.
# Debounced per-API to at most once per COMPLIANCE_WINDOW seconds so it
# doesn't spam during a quiet period where everything is legitimately healthy.
COMPLIANCE_WINDOW = int(os.environ.get("RULE_COMPLIANCE_WINDOW_SECONDS", "300"))
COMPLIANCE_MIN_SAMPLES = int(os.environ.get("RULE_COMPLIANCE_MIN_SAMPLES", "30"))


def _window_count(r, key: str, window_seconds: int, member: str, now: float) -> int:
    r.zadd(key, {member: now})
    r.zremrangebyscore(key, "-inf", now - window_seconds)
    r.expire(key, window_seconds * 2)
    return r.zcard(key)


def _emit_candidate(
    r, rule: str, category: str, api_id: str, api_name: str, method: str, path: str, evidence: dict
) -> None:
    # Trip counting is never suppressed -- the dashboard's "Rule / detector
    # trips" tile should keep climbing during a real storm even if the
    # rate cap below is holding back further LLM calls for it.
    r.hincrby(RULE_TRIP_COUNTS_KEY, rule, 1)
    if not policy.check_rate_cap(r, rule):
        return

    now = datetime.now(timezone.utc)
    r.xadd(
        CANDIDATES_STREAM,
        {
            "source": "rule",
            "rule": rule,
            "category": category,
            "api_id": api_id or "",
            "api_name": api_name or "",
            "method": method or "",
            "path": path or "",
            "triggered_at": now.isoformat(),
            "window_start": now.timestamp() - 300,
            "window_end": now.timestamp(),
            "evidence": json.dumps(evidence),
        },
        maxlen=CANDIDATES_STREAM_MAXLEN,
    )
    logger.warning("[rule:%s] tripped for api_id=%s evidence=%s", rule, api_id, evidence)


def _handle_event(r, fields: dict) -> None:
    api_id = fields.get("api_id", "")
    api_name = fields.get("api_name", "")
    ip = fields.get("ip_address", "")
    method = fields.get("method", "")
    path = fields.get("path", "")
    now = time.time()

    try:
        response_code = int(fields.get("response_code") or 0)
    except ValueError:
        response_code = 0
    try:
        latency = float(fields.get("request_time_ms") or 0)
    except ValueError:
        latency = 0.0

    member = f"{now}:{method}:{path}:{ip}"

    # -- auth failure burst --
    if response_code in (401, 403):
        count = _window_count(r, f"rules:authfail:{api_id}", AUTH_FAIL_WINDOW, member, now)
        if count >= AUTH_FAIL_THRESHOLD:
            _emit_candidate(
                r, "auth_fail_burst", "security", api_id, api_name, method, path,
                {"count": count, "window_seconds": AUTH_FAIL_WINDOW, "threshold": AUTH_FAIL_THRESHOLD, "last_ip": ip},
            )

    # -- 5xx error rate --
    total = _window_count(r, f"rules:total:{api_id}", RATE_5XX_WINDOW, member, now)
    if response_code >= 500:
        errors = _window_count(r, f"rules:5xx:{api_id}", RATE_5XX_WINDOW, member, now)
        if total >= RATE_5XX_MIN_SAMPLES and errors / total >= RATE_5XX_THRESHOLD:
            _emit_candidate(
                r, "error_rate_5xx", "error", api_id, api_name, method, path,
                {"errors": errors, "total": total, "rate": round(errors / total, 3), "threshold": RATE_5XX_THRESHOLD},
            )

    # -- per-IP abuse --
    if ip:
        ip_count = _window_count(r, f"rules:ip:{api_id}:{ip}", IP_ABUSE_WINDOW, member, now)
        if ip_count >= IP_ABUSE_THRESHOLD:
            _emit_candidate(
                r, "ip_abuse", "security", api_id, api_name, method, path,
                {"ip": ip, "count": ip_count, "window_seconds": IP_ABUSE_WINDOW, "threshold": IP_ABUSE_THRESHOLD},
            )

    # -- latency spike vs. rolling median --
    if latency > 0:
        lat_key = f"rules:latencies:{api_id}"
        history = [float(x) for x in r.lrange(lat_key, 0, -1)]
        r.lpush(lat_key, latency)
        r.ltrim(lat_key, 0, LATENCY_SAMPLE_SIZE - 1)
        r.expire(lat_key, RATE_5XX_WINDOW * 10)
        if len(history) >= LATENCY_MIN_SAMPLES:
            baseline = statistics.median(history)
            if baseline > 0 and latency >= baseline * LATENCY_MULTIPLIER:
                _emit_candidate(
                    r, "latency_spike", "traffic", api_id, api_name, method, path,
                    {"latency_ms": latency, "baseline_median_ms": baseline, "multiplier": LATENCY_MULTIPLIER},
                )

    # -- compliance: detect APIs with no authentication activity --
    # Counts all requests (including auth failures) in a longer window. If
    # the API has accumulated enough traffic but ZERO 401/403 responses, it
    # may have no authentication configured -- emit one compliance candidate
    # per COMPLIANCE_WINDOW per API (debounced via a Redis NX key) and let
    # the compliance analyst check the API's Tyk definition to confirm.
    if api_id:
        comp_total = _window_count(
            r, f"rules:compliance:total:{api_id}", COMPLIANCE_WINDOW, member, now
        )
        comp_auth_key = f"rules:compliance:authfail:{api_id}"
        if response_code in (401, 403):
            r.zadd(comp_auth_key, {member: now})
        r.zremrangebyscore(comp_auth_key, "-inf", now - COMPLIANCE_WINDOW)
        r.expire(comp_auth_key, COMPLIANCE_WINDOW * 2)
        if comp_total >= COMPLIANCE_MIN_SAMPLES and r.zcard(comp_auth_key) == 0:
            debounce_key = f"rules:compliance:debounce:{api_id}"
            if r.set(debounce_key, "1", ex=COMPLIANCE_WINDOW, nx=True):
                _emit_candidate(
                    r, "no_auth_detected", "compliance", api_id, api_name, method, path,
                    {
                        "total_requests_in_window": comp_total,
                        "auth_failures_in_window": 0,
                        "window_seconds": COMPLIANCE_WINDOW,
                        "note": "Zero authentication failures over sustained traffic — "
                                "API may have no authentication configured.",
                    },
                )

    # -- custom rules, defined via the /policy dashboard page -- every
    # built-in rule above is "match an event, count in a rolling window,
    # trip at a threshold"; a custom rule is just a user-supplied instance
    # of that same shape, using the same _window_count machinery.
    for custom in policy.load_custom_rules(r):
        if not custom.get("enabled", True):
            continue
        if custom.get("api_id") and custom["api_id"] != api_id:
            continue
        if not policy.matches(fields, custom):
            continue
        window_seconds = int(custom["window_seconds"])
        threshold = int(custom["threshold"])
        count = _window_count(r, f"rules:custom:{custom['id']}:{api_id or 'any'}", window_seconds, member, now)
        if count >= threshold:
            _emit_candidate(
                r, f"custom:{custom['id']}", custom["category"], api_id, api_name, method, path,
                {"count": count, "window_seconds": window_seconds, "threshold": threshold, "matched_field": custom["field"]},
            )


async def run() -> None:
    r = get_redis()
    ensure_group(r, TRAFFIC_STREAM, GROUP)
    logger.info(
        "rule engine started: auth_fail>=%d/%ds, 5xx_rate>=%.0f%%/%ds (min %d samples), "
        "ip_abuse>=%d/%ds, latency>=%sx rolling median",
        AUTH_FAIL_THRESHOLD, AUTH_FAIL_WINDOW, RATE_5XX_THRESHOLD * 100, RATE_5XX_WINDOW,
        RATE_5XX_MIN_SAMPLES, IP_ABUSE_THRESHOLD, IP_ABUSE_WINDOW, LATENCY_MULTIPLIER,
    )
    while True:
        try:
            resp = await asyncio.to_thread(
                r.xreadgroup, GROUP, CONSUMER, {TRAFFIC_STREAM: ">"}, count=50, block=5000
            )
            if not resp:
                continue
            for _stream, entries in resp:
                for entry_id, fields in entries:
                    try:
                        _handle_event(r, fields)
                    except Exception:
                        logger.exception("rule engine failed to process entry %s", entry_id)
                    r.xack(TRAFFIC_STREAM, GROUP, entry_id)
        except redis.exceptions.TimeoutError:
            # Expected: the client-side socket read timeout for a blocking
            # XREADGROUP call can fire a few ms before the server's own
            # `block` window elapses under normal network jitter -- it
            # just means "no new messages this cycle," not a real failure.
            # Loop back around immediately and issue another blocking read.
            continue
        except Exception:
            logger.exception("rule engine cycle failed")
            await asyncio.sleep(2)
