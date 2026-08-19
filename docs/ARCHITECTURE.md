# Architecture

This document explains how Argus's own pieces fit together and how it
connects to a customer's existing Tyk deployment. See
[`README.md`](../README.md) for setup and run instructions, and
[`AGENTIC_ARCHITECTURE.md`](AGENTIC_ARCHITECTURE.md) for how the AI
reasoning layer actually works.

## Product boundary

Argus does not provide or manage Tyk Gateway, Tyk Pump, or the customer's
Redis. Those are prerequisites the customer already runs. Argus has two
touchpoints with that infrastructure:

1. **Read access** to the Postgres table Tyk Pump writes analytics into
   (streaming engine, always active).
2. **Write access** to the Tyk Gateway Admin API (`/tyk/apis/{id}`,
   `/tyk/reload/group`) — **only when a human operator clicks
   "Approve & Execute"** on a HITL incident card. This is what applies
   the rate-limit, IP-block, or disable-API rule. Requires `TYK_GW_URL`
   and `TYK_GW_SECRET` to be set; if absent, `actions.py` returns a
   manual instruction string and makes no Tyk call.

Everything Argus itself ships is two containers with no assumption about
the customer's network, container names, or credentials.

## Components

| Component | What it is | Talks to |
|---|---|---|
| `argus-redis` | Bundled Redis — Argus's own internal pipeline state (`tyk:traffic`, `tyk:candidates`, `tyk:incidents`, `tyk:pending_approvals`, rule-trip counters). Never shared with the customer's Tyk Redis. | `argus` only |
| `argus` (pipeline) | Streaming engine, rule engine, ML detector, orchestrator — continuously monitors traffic and produces incidents | `argus-redis`, the customer's Postgres (read-only), an LLM provider API (OpenAI or Anthropic, via `PROVIDER`), optionally Langfuse (LLM call tracing, if `LANGFUSE_PUBLIC_KEY` is set) |
| `argus` (dashboard) | FastAPI web app on `:8090` — serves the operator UI, HITL approval cards, filter bar | `argus-redis`, the customer's Tyk Admin API (write, on approval only) |
| `actions.py` | Tyk enforcement module — `rate_limit()`, `block_ip()`, `disable_api()`. Called only by the dashboard's approve endpoint. | Tyk Admin API `PUT /tyk/apis/{id}`, `GET /tyk/reload/group` |
| *(customer's own)* Tyk Gateway | Prerequisite, not shipped by Argus — enforces rate limits and IP blocks after Argus writes them | the customer's own Redis |
| *(customer's own)* Tyk Pump | Prerequisite, not shipped by Argus — writes analytics into Postgres | the customer's Redis and Postgres |
| *(customer's own)* Postgres | Prerequisite — holds the analytics table Argus reads | — |

## 1. System architecture

```mermaid
flowchart TB
    subgraph customer["customer's existing infrastructure (prerequisite, not shipped by Argus)"]
        direction LR
        gw["Tyk Gateway<br/>:8080"]
        tykredis[("Tyk's own Redis")]
        pump["Tyk Pump"]
        pg[("Postgres<br/>analytics table")]
        gw --> tykredis
        pump --> tykredis
        pump --> pg
    end

    subgraph argus["Argus (this repo)"]
        direction LR
        aredis[("argus-redis<br/>internal pipeline state")]
        mon["argus<br/>streaming + rules + ML +<br/>orchestrator + dashboard"]
        mon --> aredis
    end

    operator(["Operator<br/>(browser :8090)"])
    client(["API clients"]) --> gw
    mon -->|"① read-only (always)"| pg
    mon -->|"② one call per flagged candidate"| llm(["LLM provider API<br/>OpenAI or Anthropic, via PROVIDER"])
    operator -->|"③ Approve & Execute (HITL)"| mon
    mon -->|"④ PUT /tyk/apis + reload<br/>(only on operator approval)"| gw
```

Two arrows cross the customer boundary:

① **Postgres read** — always active; the streaming engine tails the
analytics table every 3 seconds.

④ **Tyk Admin API write** — only triggered when a human operator clicks
"Approve & Execute" on a HITL incident card. `actions.py` calls
`PUT /tyk/apis/{api_id}` to apply the rate-limit / IP-block / disable
rule, then `GET /tyk/reload/group` to hot-reload. If `TYK_GW_URL` or
`TYK_GW_SECRET` are unset, no Tyk call is made and a manual instruction
is returned instead.

Argus never connects to the customer's Tyk Redis, never writes to their
Postgres, and doesn't need to share a Docker network with their stack —
just network-level reachability to Postgres (read) and the Tyk Admin API
(write, optional).

## 2. AI monitoring pipeline

`argus` is an event-driven pipeline, not a poll loop: a **streaming
engine** tails the analytics table into a Redis Stream, a **rule engine**
and a lightweight **ML detector** independently watch that stream for
threshold trips and statistical outliers, and only what they actually
flag reaches an **orchestrator** that gathers context (metrics, recent
deployments, the API's own definition if available, system docs) and
dispatches exactly one LLM call per flagged event to a specialist agent.
Ordinary traffic never triggers an LLM call. The agents are
provider-agnostic (LangChain, `PROVIDER` env var selects OpenAI or
Anthropic). Every analyst call can optionally be traced to Langfuse
(prompt/response, token usage, latency, cost) by setting
`LANGFUSE_PUBLIC_KEY` — a pure observability side channel, off by default,
with no effect on incident routing or HITL.

Full pipeline diagram, each stage's role, every tunable threshold, and a
test recipe: **[`argus/README.md`](../argus/README.md)**.

## Schema note: analytics table column names

Tyk Pump's SQL backend generates table/column names via GORM from its
internal struct, and naming can vary by Pump version. `argus/db.py`
resolves columns defensively (tries known candidates, uses whichever
exists) rather than hardcoding one naming scheme:

| Logical field (used in code) | Common column names tried |
|---|---|
| `timestamp` | `time_stamp`, `timestamp`, `created_at` |
| `api_id` | `api_id`, `apiid` |
| `api_name` | `api_name`, `apiname` |
| `method` | `method` |
| `path` | `path` |
| `response_code` | `response_code`, `responsecode` |
| `request_time_ms` | `request_time`, `requesttime` |
| `ip_address` | `ip_address`, `ipaddress` |

To check what your Tyk Pump version actually produced:

```sh
psql "$DATABASE_URL" -c '\d '"$ANALYTICS_TABLE"
```

and adjust `FIELD_CANDIDATES` in `argus/db.py` if none of the tried names
match.

## File map

Kept in one place to avoid drifting out of sync — see
[`README.md` → Project structure](../README.md#project-structure) for
the full annotated tree.
