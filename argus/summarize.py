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


def summarize_compliance(rows: list[dict]) -> dict:
    total_by_api: Counter = Counter()
    auth_failures_by_api: Counter = Counter()
    methods_by_api: defaultdict = defaultdict(set)
    status_dist_by_api: defaultdict = defaultdict(Counter)

    for r in rows:
        api = _api_key(r)
        total_by_api[api] += 1
        code = r.get("response_code")
        if code in (401, 403):
            auth_failures_by_api[api] += 1
        methods_by_api[api].add(r.get("method") or "UNKNOWN")
        status_dist_by_api[api][str(code)] += 1

    auth_coverage: dict = {}
    for api in total_by_api:
        total = total_by_api[api]
        fails = auth_failures_by_api.get(api, 0)
        auth_coverage[api] = {
            "total_requests": total,
            "auth_failures": fails,
            "auth_failure_rate": round(fails / total, 3) if total > 0 else 0,
            "http_methods": sorted(methods_by_api[api]),
            "status_distribution": dict(status_dist_by_api[api]),
        }

    return {"auth_compliance_by_api": auth_coverage}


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
