"""HITL action executor -- calls the Tyk Gateway admin API to enforce
decisions approved by a human operator.

All public functions return a human-readable result string that is written
to the incident audit trail. Failures are non-fatal: the incident is still
logged with the attempted action noted so the operator can follow up manually.

Requires env vars:
  TYK_GW_URL    -- e.g. http://host.docker.internal:8080
  TYK_GW_SECRET -- the `secret` field from tyk.conf (x-tyk-authorization)
"""

import logging
import os
import re

import httpx

logger = logging.getLogger("argus.actions")

TYK_GW_URL = os.environ.get("TYK_GW_URL", "").rstrip("/")
TYK_GW_SECRET = os.environ.get("TYK_GW_SECRET", "")

_TIMEOUT = 5


def _headers() -> dict:
    return {"x-tyk-authorization": TYK_GW_SECRET, "Content-Type": "application/json"}


def _configured() -> bool:
    return bool(TYK_GW_URL and TYK_GW_SECRET)


def _reload() -> None:
    try:
        httpx.get(f"{TYK_GW_URL}/tyk/reload/", headers=_headers(), timeout=_TIMEOUT)
    except Exception as exc:
        logger.warning("tyk hot-reload failed (non-fatal): %s", exc)


# ----------------------------------------------------------------- actions --

def block_ip(ip: str, api_id: str) -> str:
    """Add ip to the API's blacklisted_ips list in Tyk and hot-reload."""
    if not _configured():
        return f"TYK_GW_URL/TYK_GW_SECRET not configured — block {ip} on {api_id} manually"
    try:
        r = httpx.get(f"{TYK_GW_URL}/tyk/apis/{api_id}", headers=_headers(), timeout=_TIMEOUT)
        r.raise_for_status()
        api_def = r.json()
        existing = api_def.get("blacklisted_ips") or []
        if ip not in existing:
            existing.append(ip)
        api_def["blacklisted_ips"] = existing
        api_def["enable_ip_blacklisting"] = True
        httpx.put(
            f"{TYK_GW_URL}/tyk/apis/{api_id}",
            json=api_def, headers=_headers(), timeout=_TIMEOUT,
        ).raise_for_status()
        _reload()
        logger.warning("HITL ACTION: blocked IP %s on %s via Tyk", ip, api_id)
        return f"Blocked IP {ip} on {api_id} via Tyk Gateway"
    except Exception as exc:
        logger.warning("block_ip(%s, %s) failed: %s", ip, api_id, exc)
        return f"Auto-block failed ({exc}) — block {ip} on {api_id} manually in Tyk"


def disable_api(api_id: str) -> str:
    """Set active=false on the API definition and hot-reload Tyk."""
    if not _configured():
        return f"TYK_GW_URL/TYK_GW_SECRET not configured — disable {api_id} manually"
    try:
        r = httpx.get(f"{TYK_GW_URL}/tyk/apis/{api_id}", headers=_headers(), timeout=_TIMEOUT)
        r.raise_for_status()
        api_def = r.json()
        api_def["active"] = False
        httpx.put(
            f"{TYK_GW_URL}/tyk/apis/{api_id}",
            json=api_def, headers=_headers(), timeout=_TIMEOUT,
        ).raise_for_status()
        _reload()
        logger.warning("HITL ACTION: disabled API %s via Tyk", api_id)
        return f"Disabled API {api_id} via Tyk Gateway"
    except Exception as exc:
        logger.warning("disable_api(%s) failed: %s", api_id, exc)
        return f"Auto-disable failed ({exc}) — disable {api_id} manually in Tyk"


def rate_limit(api_id: str, rate: int = 50, per: int = 60) -> str:
    """Apply a global rate limit to the API via Tyk Gateway and hot-reload.

    Sets global_rate_limit on the API definition, which caps the total
    request throughput for that API regardless of who is calling it.
    """
    if not _configured():
        return (
            f"TYK_GW_URL/TYK_GW_SECRET not configured — "
            f"apply rate limit ({rate} req/{per}s) on {api_id} manually in Tyk"
        )
    try:
        r = httpx.get(f"{TYK_GW_URL}/tyk/apis/{api_id}", headers=_headers(), timeout=_TIMEOUT)
        r.raise_for_status()
        api_def = r.json()

        previous = api_def.get("global_rate_limit", {})
        api_def["global_rate_limit"] = {"rate": rate, "per": per}
        api_def["disable_rate_limit"] = False

        httpx.put(
            f"{TYK_GW_URL}/tyk/apis/{api_id}",
            json=api_def,
            headers=_headers(),
            timeout=_TIMEOUT,
        ).raise_for_status()
        _reload()

        logger.warning(
            "HITL ACTION: rate-limited %s → %d req/%ds via Tyk (was: %s)",
            api_id, rate, per, previous,
        )
        return (
            f"Rate limit applied on {api_id} via Tyk Gateway: "
            f"{rate} requests per {per}s (global). "
            f"Previous limit was {previous.get('rate', 0)} req/{previous.get('per', 0)}s. "
            f"Hot-reload triggered."
        )
    except Exception as exc:
        logger.warning("rate_limit(%s, %d, %d) failed: %s", api_id, rate, per, exc)
        return (
            f"Auto rate-limit failed ({exc}) — "
            f"manually set global_rate_limit to {rate} req/{per}s on {api_id} in Tyk"
        )


def execute_recommended(fields: dict) -> str:
    """Best-effort: parse recommended_action text and dispatch to the
    appropriate Tyk action. Returns an audit string describing what happened."""
    recommended = fields.get("recommended_action") or ""
    api_id = fields.get("api_id") or ""
    action_lower = recommended.lower()

    # Extract IP from recommended_action or evidence blob
    ip_search_text = recommended + " " + fields.get("evidence", "")
    ip_match = re.search(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", ip_search_text)

    if "block" in action_lower and ip_match:
        return block_ip(ip_match.group(1), api_id)

    if "disable" in action_lower and api_id:
        return disable_api(api_id)

    # Rate-limit: match "rate-limit", "rate limit", "throttle", "ratelimit"
    if re.search(r"rate.?limit|throttl", action_lower) and api_id:
        # Extract explicit rate from text e.g. "50 requests per 60s" or "20 req/min"
        per_min = re.search(r"(\d+)\s*req(?:uests?)?\s*(?:per|/)\s*min", action_lower)
        per_sec = re.search(r"(\d+)\s*req(?:uests?)?\s*(?:per|/)\s*(\d+)\s*s", action_lower)
        if per_min:
            rate, per = int(per_min.group(1)), 60
        elif per_sec:
            rate, per = int(per_sec.group(1)), int(per_sec.group(2))
        else:
            # Try to extract any number near rate-limit context as the rate
            nearby = re.search(r"(\d+)\s*(?:requests?|reqs?|rps)", action_lower)
            rate = int(nearby.group(1)) if nearby else 50
            per = 60
        return rate_limit(api_id, rate=rate, per=per)

    # No automatic action could be inferred — log for manual follow-up
    return f"No automatic action matched — operator should manually action: {recommended}"
