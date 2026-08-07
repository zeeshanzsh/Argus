# Argus — Multi-Agent AI Traffic Monitoring: Architecture

*For infra-level architecture (containers, networking, databases) see
[`ARCHITECTURE.md`](ARCHITECTURE.md). For every tunable env var and how to
run/extend the system, see [`argus/README.md`](../argus/README.md). This
document has one job: show the system at two distinct levels of detail —
**high-level** (what it does, for anyone) and **low-level** (exactly how
data moves, function by function, for an engineer) — and answer precisely
**how an agent learns what a rule detected.**

---

## Naming

**Argus** — the hundred-eyed giant of Greek myth, set to watch
continuously and report only what mattered. Fits on two levels: multiple
independent watchers (the rule engine and the ML detector) observe the
same traffic stream simultaneously, and the system is explicitly built to
surface only genuine anomalies. Documentation choice, not a code change.

## Is this multi-agent?

**Yes — three real agents, coordinated by a router that is not itself an
agent.** Worth being precise rather than inflating the count:

| Component | Agentic (LLM-backed)? |
|---|---|
| Rule Engine, ML Detector | No — deterministic thresholds and statistics |
| Orchestrator | No — plain code: reads a candidate, gathers context, dispatches |
| Traffic/Latency Agent, Error/Reliability Agent, Security Agent | **Yes** — each is an independent LLM call with its own persona |

This is the **routing pattern**: the orchestrator classifies nothing
itself (the category already arrives on the candidate) and hands off to
exactly *one* matching specialist — never fans out to all three. See
[`ARCHITECTURE.md`](ARCHITECTURE.md) if you want the full infra picture
around this; the rest of this document stays focused on the AI layer.

---

## High-Level Design

*What the system does, no implementation detail.*

```mermaid
flowchart LR
    A(["API Traffic"]) --> B{"Detection<br/>(rules + statistics)"}
    B -->|nothing unusual| Z(["No action —<br/>this is most traffic"])
    B -->|anomaly found| C(["AI Reasoning<br/>(one specialist agent)"])
    C --> D(["Incident Report<br/>dashboard + logs"])
```

**The one thing worth internalizing at this level:** detection is free and
runs on *every* request. Reasoning costs money and runs *only* on what
detection actually flagged. That's the entire design principle the
low-level detail below exists to implement correctly.

---

## Low-Level Design

*Exact files, functions, and data structures. This is what changes if you
modify a rule, add a fourth agent, or debug why a candidate didn't fire.*

### Components

| Stage | File | Reads | Writes |
|---|---|---|---|
| Streaming Engine | `streaming.py` | the customer's analytics table (Postgres, `ANALYTICS_TABLE`) | `tyk:traffic` (Redis Stream) |
| Rule Engine | `rules.py` | `tyk:traffic` (consumer group `rules`) | `tyk:candidates`, `stats:rule_trips` |
| ML Detector | `ml_detector.py` | `tyk:traffic` (consumer group `ml`) | `tyk:candidates`, `stats:rule_trips` |
| Orchestrator | `orchestrator.py` | `tyk:candidates` (consumer group `orchestrator`), Postgres, local files | `tyk:incidents`, logs |
| Agents | `agents/` | in-memory `context` dict from the orchestrator | `IncidentReport` (returned, not stored directly) |

### Sequence: one candidate, start to finish

```mermaid
sequenceDiagram
    participant PG as Postgres<br/>tyk_analytics
    participant STR as streaming.py
    participant TS as Redis Stream<br/>tyk:traffic
    participant RL as rules.py<br/>_handle_event()
    participant CS as Redis Stream<br/>tyk:candidates
    participant OR as orchestrator.py<br/>_gather_context()
    participant DB as db.py<br/>fetch_window()
    participant SM as summarize.py
    participant FS as Local files<br/>TYK_API_DEFINITIONS_DIR (optional),<br/>deployments.log,<br/>ARCHITECTURE.md
    participant AG as agents/<br/>run_analyst()
    participant LLM as LLM<br/>OpenAI / Anthropic

    PG->>STR: fetch_window(since) — every 3s
    STR->>TS: XADD one entry per row
    TS->>RL: XREADGROUP group=rules
    RL->>RL: rolling-window counter<br/>(Redis sorted set, per api_id)
    alt threshold crossed
        RL->>CS: XADD {source, rule, category, api_id,<br/>api_name, method, path, triggered_at, window_start,<br/>window_end, evidence}
        RL->>RL: HINCRBY stats:rule_trips
    end
    CS->>OR: XREADGROUP group=orchestrator
    OR->>DB: fetch_window(window_start)
    DB-->>OR: raw rows, last 5 minutes
    OR->>SM: summarize_traffic / _errors / _security(rows)
    SM-->>OR: metrics_window dict
    OR->>FS: read matching API definition (if TYK_API_DEFINITIONS_DIR is set)
    OR->>FS: read deployments.log (last 24h)
    OR->>FS: read first 2000 chars of ARCHITECTURE.md
    OR->>AG: run_analyst(category, context)
    AG->>AG: select SystemMessage = static<br/>persona prompt for this category
    AG->>LLM: SystemMessage + HumanMessage(json.dumps(context))
    LLM-->>AG: structured IncidentReport
    AG-->>OR: IncidentReport
    OR->>CS: XACK entry_id
```

Every arrow above is a real function call or Redis command in the
codebase — nothing here is conceptual.

---

## How agents get information about the rules — complete walkthrough

This is the part worth being exact about, because it's easy to assume an
agent "knows the rules" the way a human on-call engineer does. It
doesn't. **An agent knows exactly two things, and nothing else:**

1. **A static, per-category system prompt** — plain-English framing of
   what kinds of candidates it handles (quoted verbatim below). This is
   baked into `agents/__init__.py` and never changes between calls.
2. **The specific `context` dict the orchestrator built for *this one
   candidate*** — which rule fired, the exact numbers that tripped it,
   and everything the orchestrator could gather about the surrounding
   situation.

There is no third channel. The agent cannot query `rules.py`, cannot see
threshold values it *wasn't* triggered by, cannot recall a previous
candidate, and has no tool access — this is one single-shot call with
everything it will ever see for this incident already in the prompt.

### Step 1 — the rule fires with specific evidence

Each rule, when tripped, calls `_emit_candidate(...)` with a `rule` name,
a `category`, and an `evidence` dict unique to that rule:

| Rule | File | Category | `evidence` fields |
|---|---|---|---|
| `auth_fail_burst` | `rules.py` | `security` | `count`, `window_seconds`, `threshold`, `last_ip` |
| `ip_abuse` | `rules.py` | `security` | `ip`, `count`, `window_seconds`, `threshold` |
| `error_rate_5xx` | `rules.py` | `error` | `errors`, `total`, `rate`, `threshold` |
| `latency_spike` | `rules.py` | `traffic` | `latency_ms`, `baseline_median_ms`, `multiplier` |
| `latency_zscore` | `ml_detector.py` | `traffic` | `latency_ms`, `baseline_mean_ms`, `baseline_stddev_ms`, `zscore` |
| `novel_endpoint_combo` | `ml_detector.py` | `traffic` | `method`, `path`, `known_combos_seen` |

`category` is what routes the candidate to one of the three agents —
`security` → Security Agent, `error` → Error/Reliability Agent, `traffic`
→ Traffic/Latency Agent. The agent never sees this routing decision being
made; by the time it's invoked, the decision is already final.

### Step 2 — the candidate lands on `tyk:candidates`

Exact shape written by `_emit_candidate` (both `rules.py` and
`ml_detector.py` use this same shape):

```json
{
  "source": "rule",
  "rule": "auth_fail_burst",
  "category": "security",
  "api_id": "example-api",
  "api_name": "Example API",
  "method": "POST",
  "path": "/employee/login",
  "triggered_at": "2026-08-05T20:39:08.667673+00:00",
  "window_start": 1785962048.667673,
  "window_end": 1785962348.667673,
  "evidence": "{\"count\": 12, \"window_seconds\": 60, \"threshold\": 5, \"last_ip\": \"172.67.68.102\"}"
}
```

`window_start`/`window_end` span 5 minutes (not the rule's own 60-second
window) — that's deliberately wider, used next to pull broader context,
not the numbers that actually tripped the rule (those live in `evidence`).

### Step 3 — the orchestrator builds the full `context`

`orchestrator.py:_gather_context()` re-fetches Postgres rows since
`window_start`, re-summarizes them (fresh aggregation, independent of the
rule's own evidence), reads what local context is available, and
assembles:

```json
{
  "trigger": {
    "source": "rule",
    "rule": "auth_fail_burst",
    "category": "security",
    "api_id": "example-api",
    "api_name": "Example API",
    "method": "POST",
    "path": "/employee/login",
    "evidence": {"count": 12, "window_seconds": 60, "threshold": 5, "last_ip": "172.67.68.102"},
    "triggered_at": "2026-08-05T20:39:08.667673+00:00"
  },
  "metrics_window": {
    "auth_failures_by_api": {"Example API": 12},
    "top_ips_by_request_count": [["172.67.68.102", 15]],
    "distinct_ip_count": 1
  },
  "recent_deployments": [],
  "api_definition": "{\n  \"name\": \"Example API\",\n  \"api_id\": \"example-api\", ... }",
  "architecture_excerpt": "# Architecture\n\nThis document explains ..."
}
```

`metrics_window`'s shape depends on `category` — `security` candidates
get `summarize_security()`'s output (shown above); `error` candidates get
`summarize_errors()`'s status-code breakdown; `traffic` candidates get
`summarize_traffic()`'s request-count and latency-percentile breakdown.
`recent_deployments` is empty here because nothing was logged to
`deployments.log` (bind-mounted at the repo root) in the last 24h — if it
had entries, the agent would see them verbatim and could cite one as an
explanation. `api_definition` is `""` unless `TYK_API_DEFINITIONS_DIR` is
set and pointed at a mounted copy of the customer's own Tyk API
definitions — Argus doesn't ship or have access to those by default (see
`ARCHITECTURE.md` → Product boundary), so this field is commonly empty in
a real deployment; the agent handles that the same way it handles an
empty `recent_deployments` — it's just less it can ground its root cause
in.

### Step 4 — this entire `context` dict becomes the agent's *only* input

```python
result = structured_model.invoke([
    SystemMessage(content=system_prompt),           # static, per-category
    HumanMessage(content=json.dumps(context, default=str)),  # everything above
])
```

The system prompt for the category that fired (`security`, quoted in
full — the other two follow the identical pattern):

> *"You are the security analyst for a Tyk API Gateway deployment. You
> handle candidates about authentication failure bursts (possible
> credential stuffing / brute force) and per-IP abuse patterns.
> You are receiving a candidate anomaly that an upstream rule engine or
> statistical detector has ALREADY flagged — your job is not to re-decide
> whether it's anomalous, it is to explain it. You will be given: the
> trigger (which rule or detector fired and why, with its evidence), a
> window of surrounding traffic metrics, the affected API's own Tyk
> definition (if one was found), recent deployment log entries (if any
> are close in time), and a short system architecture excerpt. Ground
> every claim in the provided evidence. If the recent deployments or
> documentation genuinely explain what happened, say so specifically —
> cite the deployment entry or the doc detail. If nothing in the context
> explains it, say that plainly rather than speculating. Respond only
> with the required JSON."*

Notice what this prompt does **not** contain: no numeric thresholds, no
list of every rule name, no mention of "5 failures in 60 seconds." All of
that specificity comes from `context["trigger"]["evidence"]` — supplied
fresh, per call. The prompt only ever establishes the *domain* the agent
reasons in; the *facts* always come from the data.

### Step 5 — what came back, for this exact candidate

Real output, captured from this system, for the evidence shown above:

```json
{
  "title": "Auth failure burst from 172.67.68.102 on Example API",
  "severity": "high",
  "explanation": "The anomaly was flagged due to a burst of authentication failures from a single IP address, 172.67.68.102. The system recorded 12 failed authentication attempts within a 60-second window, which exceeds the threshold of 5 attempts. This behavior suggests a possible credential stuffing or brute force attack, as the count of failures is significantly higher than what would be expected from normal user behavior.",
  "root_cause": "There are no recent deployments or changes in the system documentation that explain this behavior. The API definition and architecture excerpt are not provided, so root cause could not be determined beyond the traffic pattern itself -- most consistent with credential stuffing or brute force given the single-IP concentration.",
  "recommended_action": "Implement rate limiting or temporarily block the IP address 172.67.68.102 to mitigate potential attacks and further account compromise."
}
```

Trace it back: `12` and `5` in the explanation are `evidence.count` and
`evidence.threshold` verbatim. `172.67.68.102` is `evidence.last_ip`. "No
recent deployments explain this" is the model correctly reporting that
`recent_deployments` arrived as an empty list — it isn't guessing, it's
reading the actual field. Every claim in the output traces to a specific
field in the `context` JSON above. That traceability — not the model's
general knowledge — is what `root_cause` and `explanation` are grounded
in, and it's enforced by the prompt instruction to cite specifics or say
plainly when the evidence doesn't support a definitive cause.

---

## Glossary

| Term | Meaning |
|---|---|
| **Rule** | A named, fixed-threshold check in `rules.py` (or a statistical check in `ml_detector.py`) |
| **Evidence** | The specific numbers that caused one rule to trip on one occasion — lives inside `trigger.evidence` |
| **Candidate** | One entry on `tyk:candidates` — a rule/detector's output, not yet reasoned about |
| **Category** | `traffic` / `error` / `security` — determines which single agent handles the candidate |
| **Context** | The full JSON object the orchestrator assembles and sends as the agent's entire input |
| **Incident** | The agent's structured output — `title`, `severity`, `explanation`, `root_cause`, `recommended_action` |

---

## Where to go next

- **How to run it, every tunable threshold, test recipe:** [`argus/README.md`](../argus/README.md)
- **Container/network/database layout:** [`ARCHITECTURE.md`](ARCHITECTURE.md)
- **Setup and quick start:** [`README.md`](../README.md)
