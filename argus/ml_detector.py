"""[3] ML Detector -- a lightweight *online statistical* anomaly detector,
not a trained model. There's no historical labeled dataset to train a real
model against yet, so this maintains an EWMA (exponentially weighted moving
average) + variance per (api_id, metric) in a Redis hash and flags a
z-score outlier, plus any (method, path) combination never seen before for
that API.

This catches patterns the rule engine's fixed thresholds miss -- e.g. a
gradual latency drift, or a request shape nobody configured a rule for --
at the cost of needing a short warm-up period (MIN_SAMPLES) before it has a
baseline to compare against.

Upgrade path once there's real history: train a scikit-learn
IsolationForest (or similar) periodically against `tyk_analytics`, and
swap the scoring in `_handle_event` below for a call into that model. The
rest of the pipeline (candidate schema, orchestrator, analysts) doesn't
need to change.
"""

import asyncio
import json
import logging
import math
import os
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

logger = logging.getLogger("argus.ml_detector")

GROUP = "ml"
CONSUMER = "ml-1"

EWMA_ALPHA = float(os.environ.get("ML_EWMA_ALPHA", "0.3"))
ZSCORE_THRESHOLD = float(os.environ.get("ML_ZSCORE_THRESHOLD", "3.0"))
MIN_SAMPLES = int(os.environ.get("ML_MIN_SAMPLES", "20"))
NOVEL_COMBO_BASELINE = int(os.environ.get("ML_NOVEL_COMBO_BASELINE", "5"))


def _update_ewma(r, key: str, value: float) -> tuple[float, float, int]:
    """Online EWMA mean/variance update, stored in a Redis hash. Returns
    the *prior* (mean, stddev, sample_count) so the caller scores `value`
    against the baseline as it stood before this observation."""
    raw = r.hgetall(key)
    n = int(raw.get("n", 0))
    mean = float(raw.get("mean", value))
    var = float(raw.get("var", 0.0))
    stddev = math.sqrt(var)

    if n > 0:
        diff = value - mean
        new_mean = mean + EWMA_ALPHA * diff
        new_var = (1 - EWMA_ALPHA) * (var + EWMA_ALPHA * diff * diff)
    else:
        new_mean = value
        new_var = 0.0

    r.hset(key, mapping={"n": n + 1, "mean": new_mean, "var": new_var})
    r.expire(key, 3600 * 24)
    return mean, stddev, n


def _emit_candidate(
    r, rule: str, category: str, api_id: str, api_name: str, method: str, path: str, evidence: dict
) -> None:
    # Trip counting is never suppressed by the rate cap below -- see the
    # matching comment in rules.py._emit_candidate.
    r.hincrby(RULE_TRIP_COUNTS_KEY, rule, 1)
    if not policy.check_rate_cap(r, rule):
        return

    now = datetime.now(timezone.utc)
    r.xadd(
        CANDIDATES_STREAM,
        {
            "source": "ml",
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
    logger.warning("[ml:%s] flagged for api_id=%s evidence=%s", rule, api_id, evidence)


def _handle_event(r, fields: dict) -> None:
    api_id = fields.get("api_id", "") or "unknown"
    api_name = fields.get("api_name", "")
    method = fields.get("method", "")
    path = fields.get("path", "")

    try:
        latency = float(fields.get("request_time_ms") or 0)
    except ValueError:
        latency = 0.0

    if latency > 0:
        mean, stddev, n = _update_ewma(r, f"ml:latency:{api_id}", latency)
        if n >= MIN_SAMPLES and stddev > 0:
            z = (latency - mean) / stddev
            if z >= ZSCORE_THRESHOLD:
                _emit_candidate(
                    r, "latency_zscore", "traffic", api_id, api_name, method, path,
                    {
                        "latency_ms": latency,
                        "baseline_mean_ms": round(mean, 1),
                        "baseline_stddev_ms": round(stddev, 1),
                        "zscore": round(z, 2),
                    },
                )

    if method and path:
        combo_key = f"ml:seen:{api_id}"
        combo = f"{method} {path}"
        is_new = r.sadd(combo_key, combo)
        r.expire(combo_key, 3600 * 24 * 7)
        card = r.scard(combo_key)
        # Only start flagging novel combos once a baseline of known ones
        # has built up -- otherwise every request in the first minute
        # would look "new".
        if is_new and card > NOVEL_COMBO_BASELINE:
            _emit_candidate(
                r, "novel_endpoint_combo", "traffic", api_id, api_name, method, path,
                {"method": method, "path": path, "known_combos_seen": card},
            )


async def run() -> None:
    r = get_redis()
    ensure_group(r, TRAFFIC_STREAM, GROUP)
    logger.info(
        "ML detector started: zscore>=%.1f (min %d samples warm-up), novel endpoint combos after %d-combo baseline",
        ZSCORE_THRESHOLD, MIN_SAMPLES, NOVEL_COMBO_BASELINE,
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
                        logger.exception("ml detector failed to process entry %s", entry_id)
                    r.xack(TRAFFIC_STREAM, GROUP, entry_id)
        except redis.exceptions.TimeoutError:
            # Expected: see the matching comment in rules.py -- a
            # client-side blocking-read timeout racing the server's
            # `block` window, not a real failure.
            continue
        except Exception:
            logger.exception("ml detector cycle failed")
            await asyncio.sleep(2)
