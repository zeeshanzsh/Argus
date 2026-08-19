"""[4] Orchestrator -- consumes candidate anomalies (from the rule engine
and ML detector) and, for each one, gathers correlating context before
calling the matching LLM analyst exactly once. This is the only place
Claude gets called anywhere in this pipeline -- ordinary traffic never
reaches it, only what the rule engine or ML detector actually flagged.
"""

import asyncio
import json
import logging
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

import redis

from agents import run_analyst
from db import fetch_window
from redis_streams import (
    CANDIDATES_STREAM,
    INCIDENTS_STREAM,
    INCIDENTS_STREAM_MAXLEN,
    PENDING_APPROVALS_MAXLEN,
    PENDING_APPROVALS_STREAM,
    ensure_group,
    get_redis,
)
from summarize import summarize_compliance, summarize_errors, summarize_security, summarize_traffic

logger = logging.getLogger("argus.orchestrator")

GROUP = "orchestrator"
CONSUMER = "orchestrator-1"

# Severities that require human approval before being logged as resolved.
# Incidents at these levels go to tyk:pending_approvals; all others go
# directly to tyk:incidents as before.
HITL_SEVERITIES = {
    s.strip().lower()
    for s in os.environ.get("HITL_SEVERITIES", "high,critical").split(",")
    if s.strip()
}

_APP_DIR = Path(__file__).resolve().parent

# Optional: point this at a directory of the customer's own Tyk API
# definition JSON files (e.g. a volume mount) if they want Argus to
# include the affected API's own definition as context. Argus doesn't
# ship or manage the customer's Tyk Gateway, so this is disabled by
# default -- _load_api_definition() degrades gracefully to "" when unset
# or the directory doesn't exist.
TYK_API_DEFINITIONS_DIR = (
    Path(os.environ["TYK_API_DEFINITIONS_DIR"])
    if os.environ.get("TYK_API_DEFINITIONS_DIR")
    else None
)

# Bind-mounted by docker-compose.yml (./docs/ARCHITECTURE.md:/app/ARCHITECTURE.md:ro)
# -- the Docker build context is just argus/, so this file isn't baked
# into the image; it has to arrive via a volume at runtime instead.
ARCHITECTURE_DOC = _APP_DIR / "ARCHITECTURE.md"
DEPLOYMENTS_LOG = _APP_DIR / "deployments.log"
ARCHITECTURE_EXCERPT_CHARS = 2000

SUMMARIZERS = {
    "traffic": summarize_traffic,
    "error": summarize_errors,
    "security": summarize_security,
    "compliance": summarize_compliance,
}


def _load_api_definition(api_id: str) -> str:
    if not api_id or TYK_API_DEFINITIONS_DIR is None:
        return ""
    for path in TYK_API_DEFINITIONS_DIR.glob("*.json"):
        try:
            data = json.loads(path.read_text())
        except (OSError, json.JSONDecodeError):
            continue
        if data.get("api_id") == api_id:
            return json.dumps(data, indent=2)
    return ""


def _architecture_excerpt() -> str:
    if not ARCHITECTURE_DOC.exists():
        return ""
    return ARCHITECTURE_DOC.read_text()[:ARCHITECTURE_EXCERPT_CHARS]


def _recent_deployments(within: timedelta = timedelta(hours=24)) -> list:
    if not DEPLOYMENTS_LOG.exists():
        return []
    cutoff = datetime.now(timezone.utc) - within
    lines = []
    for line in DEPLOYMENTS_LOG.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        ts_str = line.split("|", 1)[0].strip()
        try:
            ts = datetime.fromisoformat(ts_str)
        except ValueError:
            continue
        if ts >= cutoff:
            lines.append(line)
    return lines


def _gather_context(fields: dict) -> dict:
    api_id = fields.get("api_id", "")
    category = fields.get("category", "traffic")
    window_start = datetime.fromtimestamp(float(fields["window_start"]), tz=timezone.utc)

    rows = fetch_window(window_start)
    summarizer = SUMMARIZERS.get(category, summarize_traffic)
    metrics = summarizer(rows) if rows else {}

    return {
        "trigger": {
            "source": fields.get("source"),
            "rule": fields.get("rule"),
            "category": category,
            "api_id": api_id,
            "api_name": fields.get("api_name"),
            "method": fields.get("method"),
            "path": fields.get("path"),
            "evidence": json.loads(fields.get("evidence", "{}")),
            "triggered_at": fields.get("triggered_at"),
        },
        "metrics_window": metrics,
        "recent_deployments": _recent_deployments(),
        "api_definition": _load_api_definition(api_id),
        "architecture_excerpt": _architecture_excerpt(),
    }


async def run() -> None:
    r = get_redis()
    ensure_group(r, CANDIDATES_STREAM, GROUP)
    logger.info("orchestrator started, watching %s", CANDIDATES_STREAM)

    while True:
        try:
            resp = await asyncio.to_thread(
                r.xreadgroup, GROUP, CONSUMER, {CANDIDATES_STREAM: ">"}, count=10, block=5000
            )
            if not resp:
                continue
            for _stream, entries in resp:
                for entry_id, fields in entries:
                    try:
                        context = _gather_context(fields)
                        report = await asyncio.to_thread(
                            run_analyst, fields.get("category", "traffic"), context
                        )
                        incident_fields = {
                            "triggered_at": fields.get("triggered_at", ""),
                            "source": fields.get("source", ""),
                            "rule": fields.get("rule", ""),
                            "category": fields.get("category", ""),
                            "api_id": fields.get("api_id", ""),
                            "api_name": fields.get("api_name", ""),
                            "method": fields.get("method", ""),
                            "path": fields.get("path", ""),
                            "evidence": fields.get("evidence", "{}"),
                            "severity": report.severity,
                            "title": report.title,
                            "explanation": report.explanation,
                            "root_cause": report.root_cause,
                            "recommended_action": report.recommended_action,
                        }
                        if report.severity in HITL_SEVERITIES:
                            # Route to pending approvals -- human must act before resolved.
                            r.xadd(
                                PENDING_APPROVALS_STREAM,
                                {**incident_fields, "status": "pending"},
                                maxlen=PENDING_APPROVALS_MAXLEN,
                            )
                            logger.warning(
                                "PENDING APPROVAL [%s/%s] severity=%s api=%s -- %s"
                                " | awaiting human decision (approve/reject/ignore)",
                                fields.get("source"),
                                fields.get("rule"),
                                report.severity,
                                fields.get("api_id"),
                                report.title,
                            )
                        else:
                            # Low/medium: log directly, no human gate needed.
                            r.xadd(
                                INCIDENTS_STREAM,
                                {**incident_fields, "status": "auto_logged"},
                                maxlen=INCIDENTS_STREAM_MAXLEN,
                            )
                            logger.warning(
                                "INCIDENT [%s/%s] severity=%s api=%s -- %s"
                                " | root cause: %s | recommended: %s",
                                fields.get("source"),
                                fields.get("rule"),
                                report.severity,
                                fields.get("api_id"),
                                report.title,
                                report.root_cause,
                                report.recommended_action,
                            )
                    except Exception:
                        logger.exception("orchestrator failed to process candidate %s", entry_id)
                    r.xack(CANDIDATES_STREAM, GROUP, entry_id)
        except redis.exceptions.TimeoutError:
            # Expected: see the matching comment in rules.py -- a
            # client-side blocking-read timeout racing the server's
            # `block` window, not a real failure.
            continue
        except Exception:
            logger.exception("orchestrator cycle failed")
            await asyncio.sleep(2)
