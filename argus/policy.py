"""Policy layer shared by the rule engine, ML detector, and dashboard:

1. **Custom rules** -- user-defined instances of the same shape every
   built-in rule in rules.py already uses (match an event, count matches
   in a rolling window, trip at a threshold). Stored in Redis
   (CUSTOM_RULES_KEY, a hash of rule_id -> JSON) so the dashboard's
   /policy page can create/edit/disable them without a restart.

2. **Rate circuit breaker** -- every rule trip (built-in or custom) is one
   LLM call downstream. A storming or misconfigured rule could otherwise
   run up unbounded LLM spend. check_rate_cap() caps candidate emission
   per rule per rolling hour; rule-trip *counting* is never suppressed
   (stats:rule_trips keeps climbing so the dashboard still shows it's
   happening), only the expensive LLM-triggering XADD is. Custom rules
   that stay capped for several hours running are auto-disabled (built-in
   rules never are -- a built-in security rule storming usually means a
   real ongoing attack, not misconfiguration).

3. **Audit log** -- every create/update/delete/enable/disable of a custom
   rule (including auto-disable) is appended to POLICY_AUDIT_KEY, visible
   on the policy page. There's no real user-identity system here, so
   "actor" is a free-text label the caller supplies (e.g. from the
   policy page's "your name" field) -- an honesty note, not real RBAC.

4. **Backtest** -- replay a candidate rule definition against already
   fetched historical rows (db.fetch_window) to estimate how often it
   would have tripped, so an operator can sanity-check threshold/window
   before a rule goes live instead of finding out the hard way.
"""

import json
import logging
import os
import time
from datetime import datetime, timezone

from redis_streams import CUSTOM_RULES_KEY, POLICY_AUDIT_KEY, POLICY_AUDIT_MAXLEN

logger = logging.getLogger("argus.policy")

ADMIN_TOKEN = os.environ.get("POLICY_ADMIN_TOKEN") or None
MAX_CANDIDATES_PER_RULE_PER_HOUR = int(os.environ.get("MAX_CANDIDATES_PER_RULE_PER_HOUR", "20"))
AUTO_DISABLE_AFTER_CAPPED_HOURS = int(os.environ.get("POLICY_AUTO_DISABLE_AFTER_CAPPED_HOURS", "3"))

ALLOWED_FIELDS = ["path", "method", "response_code", "request_time_ms", "ip_address", "api_id"]
ALLOWED_OPS = ["equals", "not_equals", "contains", "in", "gte", "lte"]
ALLOWED_CATEGORIES = ["traffic", "error", "security", "compliance"]
MAX_ID_LENGTH = 40

_cache: dict = {"rules": None, "loaded_at": 0.0}
_CACHE_TTL_SECONDS = 10.0


def admin_enabled() -> bool:
    return ADMIN_TOKEN is not None


def check_admin(token: str | None) -> bool:
    return ADMIN_TOKEN is not None and token == ADMIN_TOKEN


# ------------------------------------------------------------ custom rules --

def load_custom_rules(r) -> list[dict]:
    """In-process cached for _CACHE_TTL_SECONDS -- the rule engine calls
    this on every traffic event, so this avoids a Redis round-trip per
    event while still picking up policy-page edits within ~10s."""
    now = time.time()
    if _cache["rules"] is not None and now - _cache["loaded_at"] < _CACHE_TTL_SECONDS:
        return _cache["rules"]
    rules = []
    for rule_id, blob in r.hgetall(CUSTOM_RULES_KEY).items():
        try:
            rule = json.loads(blob)
        except json.JSONDecodeError:
            continue
        rule["id"] = rule_id
        rules.append(rule)
    _cache["rules"] = rules
    _cache["loaded_at"] = now
    return rules


def _invalidate_cache() -> None:
    _cache["rules"] = None


def get_custom_rule(r, rule_id: str) -> dict | None:
    blob = r.hget(CUSTOM_RULES_KEY, rule_id)
    return json.loads(blob) if blob else None


def validate_rule(rule: dict) -> str | None:
    """Returns an error message, or None if the rule is valid. Every
    field is checked against a fixed whitelist -- there is no free-form
    expression evaluation anywhere in this module."""
    rule_id = rule.get("id", "")
    if not rule_id or len(rule_id) > MAX_ID_LENGTH or not all(c.isalnum() or c in "_-" for c in rule_id):
        return f"id must be 1-{MAX_ID_LENGTH} chars, alphanumeric/underscore/hyphen only"
    if rule.get("field") not in ALLOWED_FIELDS:
        return f"field must be one of {ALLOWED_FIELDS}"
    if rule.get("op") not in ALLOWED_OPS:
        return f"op must be one of {ALLOWED_OPS}"
    if rule.get("category") not in ALLOWED_CATEGORIES:
        return f"category must be one of {ALLOWED_CATEGORIES}"
    if rule.get("value") in (None, ""):
        return "value is required"
    try:
        window = int(rule.get("window_seconds"))
        threshold = int(rule.get("threshold"))
    except (TypeError, ValueError):
        return "window_seconds and threshold must be integers"
    if not (10 <= window <= 3600):
        return "window_seconds must be between 10 and 3600"
    if not (1 <= threshold <= 10_000):
        return "threshold must be between 1 and 10000"
    return None


def save_custom_rule(r, rule: dict, actor: str) -> None:
    before = get_custom_rule(r, rule["id"])
    rule.setdefault("enabled", True)
    rule.setdefault("capped_hours", 0)
    rule.pop("disabled_reason", None)
    r.hset(CUSTOM_RULES_KEY, rule["id"], json.dumps(rule))
    _invalidate_cache()
    record_audit(r, "update" if before else "create", rule["id"], before, rule, actor)


def delete_custom_rule(r, rule_id: str, actor: str) -> None:
    before = get_custom_rule(r, rule_id)
    r.hdel(CUSTOM_RULES_KEY, rule_id)
    _invalidate_cache()
    record_audit(r, "delete", rule_id, before, None, actor)


def set_rule_enabled(r, rule_id: str, enabled: bool, actor: str, reason: str = "") -> bool:
    rule = get_custom_rule(r, rule_id)
    if not rule:
        return False
    before = dict(rule)
    rule["enabled"] = enabled
    if enabled:
        rule.pop("disabled_reason", None)
        rule["capped_hours"] = 0
    else:
        rule["disabled_reason"] = reason or "manually disabled"
    r.hset(CUSTOM_RULES_KEY, rule_id, json.dumps(rule))
    _invalidate_cache()
    record_audit(r, "enable" if enabled else "disable", rule_id, before, rule, actor)
    return True


# ------------------------------------------------------------------ match --

def matches(fields: dict, rule: dict) -> bool:
    value = fields.get(rule["field"], "")
    op = rule["op"]
    target = rule["value"]
    try:
        if op == "equals":
            return str(value) == str(target)
        if op == "not_equals":
            return str(value) != str(target)
        if op == "contains":
            return str(target) in str(value)
        if op == "in":
            options = target if isinstance(target, list) else [t.strip() for t in str(target).split(",")]
            return str(value) in [str(o) for o in options]
        if op == "gte":
            return float(value or 0) >= float(target)
        if op == "lte":
            return float(value or 0) <= float(target)
    except (TypeError, ValueError):
        return False
    return False


# --------------------------------------------------------------- rate cap --

def check_rate_cap(r, rule_name: str) -> bool:
    """True if `rule_name` may emit a candidate (and therefore trigger one
    LLM call) right now. Past MAX_CANDIDATES_PER_RULE_PER_HOUR trips in a
    rolling hour, further candidates are suppressed until the window
    rolls over -- the rule keeps tripping and counting (stats:rule_trips),
    it just stops paying for LLM calls for the rest of that hour."""
    key = f"rules:rate:{rule_name}"
    count = r.incr(key)
    if count == 1:
        r.expire(key, 3600)
    if count <= MAX_CANDIDATES_PER_RULE_PER_HOUR:
        return True
    if count == MAX_CANDIDATES_PER_RULE_PER_HOUR + 1:
        logger.warning(
            "[rate-cap] %s exceeded %d candidates/hour -- suppressing further LLM calls for this rule "
            "until the window rolls over (trip counting continues)",
            rule_name, MAX_CANDIDATES_PER_RULE_PER_HOUR,
        )
        _note_capped(r, rule_name)
    return False


def _note_capped(r, rule_name: str) -> None:
    """Auto-disable is scoped to custom rules only (rule_name prefixed
    'custom:') -- a built-in rule hitting the cap is far more likely to
    mean a real, ongoing incident than a misconfiguration, so built-in
    rules are never touched here."""
    if not rule_name.startswith("custom:"):
        return
    rule_id = rule_name[len("custom:"):]
    rule = get_custom_rule(r, rule_id)
    if not rule or not rule.get("enabled", True):
        return
    rule["capped_hours"] = rule.get("capped_hours", 0) + 1
    if rule["capped_hours"] >= AUTO_DISABLE_AFTER_CAPPED_HOURS:
        rule["enabled"] = False
        rule["disabled_reason"] = (
            f"auto-disabled: hit the {MAX_CANDIDATES_PER_RULE_PER_HOUR}/hour cap "
            f"{rule['capped_hours']} hours running in a row -- likely misconfigured"
        )
        logger.warning("[policy] auto-disabling custom rule %s: %s", rule_id, rule["disabled_reason"])
        record_audit(r, "auto_disable", rule_id, None, rule, "system")
    r.hset(CUSTOM_RULES_KEY, rule_id, json.dumps(rule))
    _invalidate_cache()


# ------------------------------------------------------------------ audit --

def record_audit(r, action: str, rule_id: str, before: dict | None, after: dict | None, actor: str) -> None:
    entry = {
        "at": datetime.now(timezone.utc).isoformat(),
        "action": action,
        "rule_id": rule_id,
        "actor": actor or "admin",
        "before": before,
        "after": after,
    }
    r.lpush(POLICY_AUDIT_KEY, json.dumps(entry))
    r.ltrim(POLICY_AUDIT_KEY, 0, POLICY_AUDIT_MAXLEN - 1)


def get_audit_log(r, limit: int = 50) -> list[dict]:
    out = []
    for blob in r.lrange(POLICY_AUDIT_KEY, 0, limit - 1):
        try:
            out.append(json.loads(blob))
        except json.JSONDecodeError:
            continue
    return out


# --------------------------------------------------------------- backtest --

def backtest_rule(rule: dict, rows: list[dict]) -> dict:
    """Replay a (not-yet-saved) rule definition against historical traffic
    rows to estimate how many times it would have tripped -- lets an
    operator sanity-check threshold/window before enabling a rule live."""
    window_seconds = int(rule["window_seconds"])
    threshold = int(rule["threshold"])
    api_id = rule.get("api_id") or None

    matched_ts = []
    for row in rows:
        if api_id and row.get("api_id") != api_id:
            continue
        if matches(row, rule):
            ts = row.get("timestamp")
            if ts is None:
                continue
            matched_ts.append(ts.timestamp() if hasattr(ts, "timestamp") else float(ts))
    matched_ts.sort()

    trip_count = 0
    window_start_idx = 0
    for i, t in enumerate(matched_ts):
        while t - matched_ts[window_start_idx] > window_seconds:
            window_start_idx += 1
        if (i - window_start_idx + 1) >= threshold:
            trip_count += 1
            window_start_idx = i + 1  # don't double-count the same burst repeatedly

    return {"matched_events": len(matched_ts), "would_have_tripped": trip_count}
