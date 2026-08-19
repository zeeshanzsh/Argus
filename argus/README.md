# Argus — AI Monitoring Pipeline

The `argus` container watches everything flowing through your Tyk
Gateway (via the analytics table your Tyk Pump already writes to) and
uses an LLM to explain and triage the anomalies that actually matter —
not everything, on a timer, whether anything happened or not.

**Ordinary traffic never reaches an LLM call.** Only a candidate a rule or
the statistical detector actually flagged does, and each candidate gets
exactly one LLM call.

**Provider-agnostic.** The analyst agents (`agents/`) are written once
against [LangChain](https://python.langchain.com)'s chat-model
abstraction, not a specific vendor SDK. Which provider actually runs is a
`PROVIDER` env var (`openai` or `anthropic`) -- switching is a restart, not
a rewrite. See [`.env.example`](../.env.example) and the env vars table
below.

## Pipeline

```mermaid
flowchart TB
    pg[("Customer's analytics table<br/>(Postgres, written by their Tyk Pump)")]

    subgraph one["argus container -- one process, six concurrent stages"]
        direction TB
        stream["[1] Streaming Engine<br/>streaming.py"]
        rules["[2] Rule Engine<br/>rules.py"]
        ml["[3] ML Detector<br/>ml_detector.py"]
        orch["[4] Orchestrator<br/>orchestrator.py"]
        dash["[6] Dashboard<br/>dashboard/ :8090"]
    end

    analysts[["[5] LLM Analysts<br/>agents/<br/>traffic / error / security / compliance"]]
    log[("stdout + /app/logs/argus.log")]

    pg -->|tails every ~3s, read-only| stream
    stream -->|XADD| traffic[("Redis Stream<br/>tyk:traffic")]
    traffic -->|consumer group: rules| rules
    traffic -->|consumer group: ml| ml
    rules -->|XADD on threshold trip<br/>+ HINCRBY stats:rule_trips| cand[("Redis Stream<br/>tyk:candidates")]
    ml -->|XADD on statistical outlier<br/>+ HINCRBY stats:rule_trips| cand
    cand -->|consumer group: orchestrator| orch
    orch -->|gathers context, one call per candidate| analysts
    analysts -->|IncidentReport| orch
    orch -->|XADD| inc[("Redis Stream<br/>tyk:incidents")]
    orch -->|logs| log
    traffic -.read-only.-> dash
    cand -.read-only.-> dash
    inc -.read-only.-> dash
```

All Redis Streams live on **argus-redis** -- a small Redis instance
Argus bundles for its own internal pipeline state, entirely separate from
the customer's Tyk Gateway's own Redis (Argus never connects to that).

**Honesty note:** this is not sub-second streaming. Worst-case latency
from a request hitting the gateway to it being evaluated here is roughly
Tyk Pump's own `purge_delay` (commonly 10s) plus the streaming engine's
~3s poll of Postgres. What Redis Streams actually buys here is the
**consumer-group architecture** -- the rule engine and ML detector each
read `tyk:traffic` independently, with their own cursor, and can be
restarted or fall behind without losing or duplicating events for the
other. That's the real value, not raw speed.

## The six stages

### [1] Streaming Engine -- `streaming.py`

Tails the customer's analytics table (reusing `db.py`'s cursor-based
query, read-only) and republishes every new row onto the `tyk:traffic`
Redis Stream. This is the only stage that talks to Postgres on the hot
path; everything downstream works off the stream.

### [2] Rule Engine -- `rules.py`

Reads `tyk:traffic` via consumer group `rules`. Maintains rolling windows
in Redis (sorted sets, trimmed on read) per API and evaluates five fixed
threshold rules, plus any custom rules defined via the `/policy` dashboard
page. Every threshold is an env var:

| Rule | Env vars | Default |
|---|---|---|
| Auth failure burst (401/403) | `RULE_AUTH_FAIL_THRESHOLD` / `RULE_AUTH_FAIL_WINDOW_SECONDS` | 5 in 60s |
| 5xx error rate | `RULE_5XX_RATE_THRESHOLD` / `RULE_5XX_WINDOW_SECONDS` / `RULE_5XX_MIN_SAMPLES` | 20% in 60s, min 5 samples |
| Per-IP abuse | `RULE_IP_ABUSE_THRESHOLD` / `RULE_IP_ABUSE_WINDOW_SECONDS` | 50 requests in 60s |
| Latency spike | `RULE_LATENCY_MULTIPLIER` / `RULE_LATENCY_MIN_SAMPLES` | 5x rolling median, min 10 samples |
| No authentication detected | `RULE_COMPLIANCE_WINDOW_SECONDS` / `RULE_COMPLIANCE_MIN_SAMPLES` | 300s window, min 30 samples, zero 401/403s in that window |

A trip `XADD`s one candidate onto `tyk:candidates` with the rule name,
category (`security` / `error` / `traffic` / `compliance`), and the
evidence (counts, rates, thresholds) that tripped it.

### [3] ML Detector -- `ml_detector.py`

Also reads `tyk:traffic`, via its own consumer group `ml`, independent of
the rule engine. This is a **lightweight online statistical detector**, not
a trained model -- there's no historical labeled dataset to train one
against yet:

- **EWMA + z-score per `(api_id, metric)`**, stored in a Redis hash.
  Flags a request whose latency is `ML_ZSCORE_THRESHOLD` (default `3.0`)
  standard deviations from the running mean, once `ML_MIN_SAMPLES`
  (default `20`) observations have built up a baseline.
- **First-seen `(method, path)` combos.** Once an API has `ML_NOVEL_COMBO_BASELINE`
  (default `5`) known combinations, a brand new one gets flagged --
  catches request shapes nobody wrote a rule for.

This catches drift and shapes the rule engine's fixed thresholds miss, at
the cost of a warm-up period before it has a baseline.

**Upgrade path:** once the analytics table has real history, train a
scikit-learn `IsolationForest` (or similar) periodically and swap the
scoring in `ml_detector.py:_handle_event` for a call into that model. The
candidate schema, orchestrator, and analysts don't need to change --
they only care that a candidate landed on `tyk:candidates`, not which
detector produced it.

### [4] Orchestrator -- `orchestrator.py`

Reads `tyk:candidates` via consumer group `orchestrator`. For each
candidate, gathers correlating context before calling an LLM:

- **Metrics window** -- re-summarizes the surrounding traffic
  (`summarize.py`, reused from `db.py:fetch_window`) so the analyst sees
  more than just the single trigger event.
- **Recent deployments** -- tails `deployments.log` (bind-mounted at the
  repo root, last 24h). Append a line (`<ISO8601 timestamp> |
  <description>`) whenever you deploy or change something -- this is a
  plain local file your own deploy tooling can append to directly, not
  Docker introspection (mounting the Docker socket into this container to
  read real container-restart history is a real privilege escalation and
  wasn't worth it here).
- **The affected API's own Tyk definition** -- optional, only if
  `TYK_API_DEFINITIONS_DIR` is set and mounted (see the top-level
  [`README.md`](../README.md)). Argus doesn't have access to the
  customer's Tyk API definitions by default, so this is commonly empty in
  a real deployment -- the agent handles that the same way it handles an
  empty `recent_deployments`, it's just less to ground a root cause in.
- **System documentation** -- the first ~2000 characters of
  `docs/ARCHITECTURE.md`.

It then routes the candidate to the matching analyst (by `category`) and
logs the resulting incident report. This is also the natural place to add
real alerting later (a webhook call to Slack, PagerDuty, your own
incident system) -- exactly one call site, right after the `logger.warning(...)`
in `orchestrator.py:run`.

### [5] LLM Analysts -- `agents/`

Four personas -- **Traffic/Latency**, **Error/Reliability**, **Security**,
**Compliance** -- one LLM call each, only when the orchestrator dispatches
to them.
Unlike the old always-on specialists this design replaced, they don't
decide *whether* something is anomalous (the rule engine / ML detector
already did); their job is to **explain** it and find its **root cause**
using the gathered context, and say plainly if nothing in the context
actually explains it rather than inventing a cause. Output is a structured
`IncidentReport`:

```json
{
  "title": "one-line incident summary",
  "severity": "low | medium | high | critical",
  "explanation": "what happened and why it was flagged",
  "root_cause": "the underlying reason -- cites a deployment/doc/API-definition detail if one explains it",
  "recommended_action": "one concrete next step"
}
```

**Provider-agnostic via LangChain.** `run_analyst()` is written once
against `langchain_core`'s `BaseChatModel` interface
(`.with_structured_output(IncidentReport)`), not a specific vendor SDK.
`agents/__init__.py` picks the concrete model with a small factory keyed on the
`PROVIDER` env var:

| `PROVIDER` | Backend | Default model (`LLM_MODEL` override) |
|---|---|---|
| `openai` (default) | `langchain_openai.ChatOpenAI` | `gpt-4o-mini` |
| `anthropic` | `langchain_anthropic.ChatAnthropic` | `claude-sonnet-5` |

Switching providers is a `.env` edit (`PROVIDER=anthropic`) plus
`docker compose up -d argus` -- no code change, since `orchestrator.py`
only ever calls the provider-agnostic `run_analyst(category, context)`.

**Known tradeoff:** Anthropic's explicit prompt-cache markers
(`cache_control: ephemeral`) aren't wired into this abstraction --
OpenAI's server-side prompt caching is automatic with no client-side knob,
so a call site meant to work identically on both providers can't express
"cache this" in a way that means the same thing on either. If you run with
`PROVIDER=anthropic` for a while and want the cache savings back, that's a
small provider-specific addition worth making in `_build_chat_model()` at
that point, not a default carried for a provider you're not using.

**Observability (optional): Langfuse.** Every analyst call can be traced
to [Langfuse](https://langfuse.com) -- full prompt/response, token usage,
latency, and cost -- for free-form debugging and prompt iteration outside
the incident pipeline itself. Off by default; setting `LANGFUSE_PUBLIC_KEY`
(plus `LANGFUSE_SECRET_KEY`, and `LANGFUSE_BASE_URL` if self-hosting rather
than using Langfuse Cloud) turns it on with no other code change --
`agents/__init__.py` builds a `langfuse.langchain.CallbackHandler` once at
import time and attaches it to each `run_analyst()` invocation. Each call
becomes a trace named `analyst:<category>`, grouped into a Langfuse
*session* by `api_id` (so every call investigating the same API clusters
together) and tagged `category:<category>` / `rule:<rule>` for filtering.
This is a side channel purely for observability -- it has no effect on
`IncidentReport`, HITL routing, or anything written to `tyk:incidents`.

### [6] Dashboard -- `dashboard/`

A **read-only** status page at **http://localhost:8090** (configurable
via `DASHBOARD_PORT`) -- no new container, no new database, it's a sixth
asyncio task in the same `argus` process, reading the same Redis Streams
and counters the other stages already write, plus a light Postgres query
for the traffic chart:

- **Incidents by severity (24h)** -- stat tiles, one per severity level.
- **Traffic-over-time chart** -- request volume in the last hour, bucketed,
  queried directly from the analytics table.
- **Incident cards** -- severity, title, rule, affected API, root cause,
  and recommended action for each recent incident.
- **Rule / detector trip counts** and **pipeline stream depths**.

Plain server-rendered HTML with a 5-second `<meta refresh>` -- no build
step, no charting library, system fonts only (no CDN dependency, so it
renders correctly in on-prem/air-gapped environments). Supports light and
dark theme (follows your OS setting, with a manual toggle). `GET
/api/incidents` returns the same recent-incidents data as JSON if you
want it programmatically.

## Try it

Don't have a real Tyk deployment to point this at yet? See
[`examples/`](../examples/) for a throwaway, self-contained
Tyk+Redis+Postgres stack, and use its gateway URL (`http://localhost:8080`
by default) for the trigger recipe below.

```sh
docker compose build argus
docker compose up -d argus
docker compose logs -f argus
```

You should see all six stages log a startup line, and the streaming
engine start moving rows once there's traffic. Open
**http://localhost:8090** to watch it visually. Generate a few ordinary
requests and confirm **nothing** gets logged (or shows up as an incident)
beyond debug-level activity -- that's the entire point of the
rule/ML-detector gate in front of the LLM.

Then trigger a real anomaly matching the classic example -- a burst of 401s
(against the `examples/` stack's gateway, or your own):

```sh
for i in $(seq 1 15); do curl -s -o /dev/null http://localhost:8080/example/status/401; done
```

Within a few seconds you should see, in order: the rule engine trip
`auth_fail_burst`, a candidate land on `tyk:candidates`, the orchestrator
dispatch to the Security analyst, and one `INCIDENT [...]` log line with
severity, title, root cause, and a recommended action -- and the same
incident should appear on the dashboard within 5 seconds (its
auto-refresh interval).

Sanity-check the streams directly if you want to see the raw events:

```sh
docker exec argus-redis redis-cli XLEN tyk:traffic
docker exec argus-redis redis-cli XLEN tyk:candidates
docker exec argus-redis redis-cli XRANGE tyk:candidates - + COUNT 5
```

## Env vars reference

| Var | Default | Purpose |
|---|---|---|
| `DATABASE_URL` | *(unset)* | Full Postgres connection string -- wins over the discrete fields below if set |
| `POSTGRES_HOST` / `PORT` / `USER` / `PASSWORD` / `DB` | *(required unless `DATABASE_URL` set)* | The customer's existing Tyk Pump analytics database |
| `ANALYTICS_TABLE` | `tyk_analytics` | Table name Tyk Pump writes analytics rows into |
| `TYK_API_DEFINITIONS_DIR` | *(unset, feature disabled)* | Optional: mounted directory of the customer's Tyk API definition JSON files |
| `PROVIDER` | `openai` | Which LLM backend `agents/` uses -- `openai` or `anthropic` |
| `LLM_MODEL` | *(provider default)* | Override the model within the chosen provider |
| `OPENAI_API_KEY` | required if `PROVIDER=openai` | |
| `ANTHROPIC_API_KEY` | required if `PROVIDER=anthropic` | |
| `REDIS_HOST` | `argus-redis` | Argus's own bundled Redis (never the customer's Tyk Redis) |
| `REDIS_PORT` | `6379` | |
| `REDIS_STREAM_DB` | `0` | DB index on Argus's Redis instance |
| `REDIS_PASSWORD` | *(unset)* | If pointing at a password-protected Redis |
| `RULE_AUTH_FAIL_THRESHOLD` / `_WINDOW_SECONDS` | `5` / `60` | Auth-fail burst rule |
| `RULE_5XX_RATE_THRESHOLD` / `_WINDOW_SECONDS` / `RULE_5XX_MIN_SAMPLES` | `0.2` / `60` / `5` | 5xx rate rule |
| `RULE_IP_ABUSE_THRESHOLD` / `_WINDOW_SECONDS` | `50` / `60` | Per-IP abuse rule |
| `RULE_LATENCY_MULTIPLIER` / `RULE_LATENCY_MIN_SAMPLES` | `5` / `10` | Latency spike rule |
| `RULE_COMPLIANCE_WINDOW_SECONDS` / `RULE_COMPLIANCE_MIN_SAMPLES` | `300` / `30` | No-authentication-detected rule |
| `HITL_SEVERITIES` | `high,critical` | Severities routed to `tyk:pending_approvals` for human approval; everything else auto-logs |
| `TYK_GW_URL` / `TYK_GW_SECRET` | *(unset, HITL execute disabled)* | Tyk Admin API, used by `actions.py` only when an operator clicks Approve |
| `ML_EWMA_ALPHA` | `0.3` | EWMA smoothing factor |
| `ML_ZSCORE_THRESHOLD` | `3.0` | Std-deviations from baseline to flag |
| `ML_MIN_SAMPLES` | `20` | Warm-up before z-score flags fire |
| `ML_NOVEL_COMBO_BASELINE` | `5` | Known combos before "first-seen" starts flagging |
| `DASHBOARD_PORT` | `8090` | Port for the read-only status page |
| `LOG_LEVEL` | `INFO` | Set `DEBUG` to see per-call token/usage metadata |
| `LANGFUSE_PUBLIC_KEY` | *(unset, feature disabled)* | Optional: enables Langfuse tracing of every analyst LLM call |
| `LANGFUSE_SECRET_KEY` | required if `LANGFUSE_PUBLIC_KEY` set | |
| `LANGFUSE_BASE_URL` | Langfuse Cloud | Point at a self-hosted Langfuse instance instead of Langfuse Cloud |
