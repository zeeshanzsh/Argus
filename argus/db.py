"""Reads the customer's Tyk Pump analytics table out of Postgres.

Argus doesn't manage or provide Tyk Pump -- the customer's own Tyk
Gateway deployment is expected to already have Tyk Pump's SQL backend
writing analytics into a Postgres table. Argus only needs read access.

Tyk Pump's SQL backend generates that table's column names via GORM from
its internal AnalyticsRecord struct, and exact column naming can vary
slightly by Tyk Pump version. To avoid hard-failing on a naming mismatch,
each logical field below lists candidate column names in priority order
-- whichever one actually exists in the table is used.

Point this at the customer's database with either:
  - DATABASE_URL -- a full connection string (escape hatch for SSL params,
    IAM auth tokens, connection pooling options, etc.), or
  - discrete POSTGRES_HOST / POSTGRES_PORT / POSTGRES_USER /
    POSTGRES_PASSWORD / POSTGRES_DB -- friendlier for filling in a .env
    template without hand-building a connection string.
DATABASE_URL wins if both are set.

ANALYTICS_TABLE defaults to "tyk_analytics" but is configurable -- match
whatever table name the customer's Tyk Pump config actually uses.

To confirm the real column names once Pump has written some rows:

    psql "$DATABASE_URL" -c '\\d '"$ANALYTICS_TABLE"

and adjust FIELD_CANDIDATES below if the customer's Pump version differs.
"""

import logging
import os
from datetime import datetime

import psycopg2
import psycopg2.extras

logger = logging.getLogger("argus.db")


def _resolve_database_url() -> str:
    if os.environ.get("DATABASE_URL"):
        return os.environ["DATABASE_URL"]
    host = os.environ["POSTGRES_HOST"]
    port = os.environ.get("POSTGRES_PORT", "5432")
    user = os.environ["POSTGRES_USER"]
    password = os.environ["POSTGRES_PASSWORD"]
    dbname = os.environ["POSTGRES_DB"]
    return f"postgresql://{user}:{password}@{host}:{port}/{dbname}"


DATABASE_URL = _resolve_database_url()
ANALYTICS_TABLE = os.environ.get("ANALYTICS_TABLE", "tyk_analytics")

FIELD_CANDIDATES = {
    "timestamp": ["time_stamp", "timestamp", "created_at"],
    "api_id": ["api_id", "apiid"],
    "api_name": ["api_name", "apiname"],
    "method": ["method"],
    "path": ["path"],
    "response_code": ["response_code", "responsecode"],
    "request_time_ms": ["request_time", "requesttime"],
    "ip_address": ["ip_address", "ipaddress"],
}


def _connect():
    return psycopg2.connect(DATABASE_URL)


def _resolve_columns(conn) -> dict:
    with conn.cursor() as cur:
        cur.execute(
            "select column_name from information_schema.columns where table_name = %s",
            (ANALYTICS_TABLE,),
        )
        existing = {row[0] for row in cur.fetchall()}

    resolved = {}
    for logical_name, candidates in FIELD_CANDIDATES.items():
        for candidate in candidates:
            if candidate in existing:
                resolved[logical_name] = candidate
                break
    return resolved


def fetch_window(since: datetime) -> list[dict]:
    """Return raw analytics rows (as logical-field dicts) written since `since`.

    Returns [] if the table doesn't exist yet, or has no recognizable
    timestamp column -- e.g. Tyk Pump hasn't written its first batch, or
    ANALYTICS_TABLE / FIELD_CANDIDATES don't match this Pump version yet.
    """
    conn = _connect()
    try:
        columns = _resolve_columns(conn)
        if "timestamp" not in columns:
            logger.warning(
                "%s table not found yet (or has no recognizable timestamp column) "
                "-- check ANALYTICS_TABLE and that Tyk Pump has written data",
                ANALYTICS_TABLE,
            )
            return []

        select_cols = ", ".join(f'"{col}"' for col in columns.values())
        ts_col = columns["timestamp"]

        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(
                f'select {select_cols} from {ANALYTICS_TABLE} '
                f'where "{ts_col}" >= %s order by "{ts_col}" asc',
                (since,),
            )
            rows = cur.fetchall()

        reverse = {column: logical for logical, column in columns.items()}
        return [{reverse[col]: value for col, value in row.items()} for row in rows]
    finally:
        conn.close()


def fetch_traffic_buckets(since: datetime, bucket_seconds: int = 60) -> list[dict]:
    """Return [{"bucket_start": datetime, "count": int}, ...] for dashboard
    charting -- request counts in fixed-size time buckets since `since`,
    oldest first. Buckets with zero traffic are omitted; the caller fills
    gaps if it wants a continuous series."""
    conn = _connect()
    try:
        columns = _resolve_columns(conn)
        if "timestamp" not in columns:
            return []
        ts_col = columns["timestamp"]
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(
                f'select to_timestamp(floor(extract(epoch from "{ts_col}") / %s) * %s) as bucket_start, '
                f'count(*) as count '
                f'from {ANALYTICS_TABLE} where "{ts_col}" >= %s '
                f'group by bucket_start order by bucket_start asc',
                (bucket_seconds, bucket_seconds, since),
            )
            return list(cur.fetchall())
    finally:
        conn.close()
