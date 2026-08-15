"""Shared Redis Streams configuration for the monitoring pipeline. All four
stages (streaming, rules, ml_detector, orchestrator) import from here so the
stream names and connection settings live in exactly one place.

This Redis instance is Argus's own -- internal pipeline state only, never
shared with the customer's Tyk Gateway's Redis. Argus bundles a small
dedicated Redis by default (see docker-compose.yml's argus-redis service),
but REDIS_HOST/PORT/DB/PASSWORD can point anywhere the customer prefers
(e.g. their own Redis, a managed instance) -- it doesn't need to be
reachable from or related to Tyk's own Redis usage at all.
"""

import os

import redis

REDIS_HOST = os.environ.get("REDIS_HOST", "argus-redis")
REDIS_PORT = int(os.environ.get("REDIS_PORT", "6379"))
REDIS_STREAM_DB = int(os.environ.get("REDIS_STREAM_DB", "0"))
REDIS_PASSWORD = os.environ.get("REDIS_PASSWORD") or None

TRAFFIC_STREAM = "tyk:traffic"
CANDIDATES_STREAM = "tyk:candidates"
INCIDENTS_STREAM = "tyk:incidents"
PENDING_APPROVALS_STREAM = "tyk:pending_approvals"
RULE_TRIP_COUNTS_KEY = "stats:rule_trips"

# Policy: user-defined custom rules (a Redis hash, rule_id -> JSON) and a
# capped audit log of every change made to them -- see policy.py.
CUSTOM_RULES_KEY = "argus:custom_rules"
POLICY_AUDIT_KEY = "argus:policy_audit"
POLICY_AUDIT_MAXLEN = 200

# Approximate MAXLEN caps so these streams don't grow unbounded over a
# long-running deployment -- Redis trims old entries lazily (the `~` /
# approximate=True behavior), which is cheap.
TRAFFIC_STREAM_MAXLEN = 20_000
CANDIDATES_STREAM_MAXLEN = 5_000
INCIDENTS_STREAM_MAXLEN = 2_000
PENDING_APPROVALS_MAXLEN = 500

_client: redis.Redis | None = None


def get_redis() -> redis.Redis:
    global _client
    if _client is None:
        _client = redis.Redis(
            host=REDIS_HOST,
            port=REDIS_PORT,
            db=REDIS_STREAM_DB,
            password=REDIS_PASSWORD,
            decode_responses=True,
            # Comfortably longer than the 5s `block` used by every
            # XREADGROUP call in this pipeline -- avoids the client-side
            # socket timeout racing the server-side blocking-read window
            # (see the redis.exceptions.TimeoutError handling in
            # rules.py / ml_detector.py / orchestrator.py for when it
            # still happens under load anyway).
            socket_timeout=15,
            socket_keepalive=True,
        )
    return _client


def ensure_group(client: redis.Redis, stream: str, group: str) -> None:
    """Create a consumer group starting from the beginning of the stream.
    Idempotent -- Redis errors if the group already exists, which is
    treated as success rather than raised."""
    try:
        client.xgroup_create(stream, group, id="0", mkstream=True)
    except redis.exceptions.ResponseError as e:
        if "BUSYGROUP" not in str(e):
            raise
