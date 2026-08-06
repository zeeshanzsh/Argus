"""[1] Streaming Engine -- tails tyk_analytics and republishes each row onto
a Redis Stream (`tyk:traffic`) so downstream consumers (the rule engine and
ML detector) can read it independently, each with its own cursor and replay
semantics via a Redis consumer group, decoupled from Postgres/Pump's own
write cadence.

Honesty note: this is not sub-second streaming. Worst-case latency from a
request hitting the gateway to it showing up here is roughly Tyk Pump's own
purge_delay (10s, see pump/pump.conf) plus this loop's poll interval below.
The value Redis Streams adds is the consumer-group architecture downstream
(independent, replayable, backpressure-aware readers) -- not raw speed.
"""

import asyncio
import logging
from datetime import datetime, timedelta, timezone

from db import fetch_window
from redis_streams import TRAFFIC_STREAM, TRAFFIC_STREAM_MAXLEN, get_redis

logger = logging.getLogger("argus.streaming")

POLL_SECONDS = 3


def _to_fields(row: dict) -> dict:
    fields = {}
    for key, value in row.items():
        if value is None:
            fields[key] = ""
        elif isinstance(value, datetime):
            fields[key] = value.isoformat()
        else:
            fields[key] = str(value)
    return fields


async def run() -> None:
    r = get_redis()
    since = datetime.now(timezone.utc)
    logger.info("streaming engine started, tailing tyk_analytics every %ds", POLL_SECONDS)

    while True:
        try:
            rows = await asyncio.to_thread(fetch_window, since)
            for row in rows:
                r.xadd(TRAFFIC_STREAM, _to_fields(row), maxlen=TRAFFIC_STREAM_MAXLEN)
            if rows:
                since = rows[-1]["timestamp"] + timedelta(microseconds=1)
                logger.debug("published %d row(s) to %s", len(rows), TRAFFIC_STREAM)
        except Exception:
            logger.exception("streaming engine cycle failed")
        await asyncio.sleep(POLL_SECONDS)
