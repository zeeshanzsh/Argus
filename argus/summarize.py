"""Turns raw Tyk analytics rows into the compact per-domain summaries that
get handed to each specialist agent, so Claude reasons over aggregates
instead of raw request-by-request logs."""

import statistics
from collections import Counter, defaultdict


def _api_key(row: dict) -> str:
    return row.get("api_name") or row.get("api_id") or "unknown"


def summarize_traffic(rows: list[dict]) -> dict:
    request_counts = Counter(_api_key(r) for r in rows)

    latencies_by_api = defaultdict(list)
    for r in rows:
        rt = r.get("request_time_ms")
        if rt is not None:
            latencies_by_api[_api_key(r)].append(rt)

    latency_by_api = {}
    for api, values in latencies_by_api.items():
        values.sort()
        latency_by_api[api] = {
            "count": len(values),
            "p50_ms": statistics.median(values),
            "p95_ms": values[max(0, int(len(values) * 0.95) - 1)],
            "max_ms": max(values),
        }

    return {
        "request_counts_by_api": dict(request_counts),
        "latency_by_api": latency_by_api,
    }


def summarize_errors(rows: list[dict]) -> dict:
    per_api_status = defaultdict(Counter)
    for r in rows:
        code = r.get("response_code")
        per_api_status[_api_key(r)][str(code)] += 1

    return {
        "status_counts_by_api": {
            api: dict(counts) for api, counts in per_api_status.items()
        }
    }


def summarize_security(rows: list[dict]) -> dict:
    auth_failures_by_api = Counter()
    requests_by_ip = Counter()

    for r in rows:
        code = r.get("response_code")
        if code in (401, 403):
            auth_failures_by_api[_api_key(r)] += 1
        ip = r.get("ip_address")
        if ip:
            requests_by_ip[ip] += 1

    return {
        "auth_failures_by_api": dict(auth_failures_by_api),
        "top_ips_by_request_count": requests_by_ip.most_common(10),
        "distinct_ip_count": len(requests_by_ip),
    }
