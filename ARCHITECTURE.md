# Architecture

This document explains how Argus's own pieces fit together and how it
connects to a customer's existing Tyk deployment. See `README.md` for
setup and run instructions, and
[`AGENTIC_ARCHITECTURE.md`](AGENTIC_ARCHITECTURE.md) for how the AI
reasoning layer actually works.

## Product boundary

Argus does not provide or manage Tyk Gateway, Tyk Pump, or the customer's
Redis. Those are prerequisites the customer already runs. Argus's only
touchpoint with that infrastructure is **read access to the Postgres
table Tyk Pump already writes analytics into**. Everything Argus itself
ships is two containers with no assumption about the customer's network,
container names, or credentials.

## Components

| Component | What it is | Talks to |
|---|---|---|
| `argus-redis` | Bundled Redis — Argus's own internal pipeline state (`tyk:traffic`, `tyk:candidates`, `tyk:incidents`, rule-trip counters). Never shared with the customer's Tyk Redis. | `argus` only |
| `argus` | The monitoring pipeline + dashboard (Python) — see `argus/README.md` | `argus-redis`, the customer's Postgres (read-only), an LLM provider API (OpenAI or Anthropic, via `PROVIDER`) |
| *(customer's own)* Tyk Gateway | Prerequisite, not shipped by Argus | the customer's own Redis |
| *(customer's own)* Tyk Pump | Prerequisite, not shipped by Argus — writes analytics into Postgres | the customer's Redis and Postgres |
| *(customer's own)* Postgres | Prerequisite — holds the analytics table Argus reads | — |

## 1. System architecture

```mermaid
flowchart TB
    subgraph customer["customer's existing infrastructure (prerequisite, not shipped by Argus)"]
        direction LR
        gw["Tyk Gateway"]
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

    client(["API clients"]) --> gw
    mon -->|read-only| pg
    mon -->|one call per flagged candidate| llm(["LLM provider API<br/>OpenAI or Anthropic, via PROVIDER"])
```

The only arrow crossing the boundary is Argus reading Postgres. Argus
never connects to the customer's Tyk Redis, never writes to their
database, and doesn't need to share a Docker network with their stack —
just network-level reachability to Postgres.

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
Anthropic).

Full pipeline diagram, each stage's role, every tunable threshold, and a
test recipe: **[`argus/README.md`](argus/README.md)**.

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

```
TYK_GW/
├── docker-compose.yml          # THE PRODUCT: argus-redis + argus. Nothing else.
├── .env.example                 # POSTGRES_*, ANALYTICS_TABLE, REDIS_*, PROVIDER, API keys
├── deployments.log              # bind-mounted -- orchestrator's correlation input
├── ARCHITECTURE.md              # this file
├── AGENTIC_ARCHITECTURE.md      # how the AI reasoning layer works, in detail
├── argus/                       # the product -- see argus/README.md for full detail
│   ├── db.py                   # column-defensive Postgres reader; DATABASE_URL or discrete POSTGRES_* fields
│   ├── summarize.py             # raw rows -> per-domain aggregate stats
│   ├── redis_streams.py         # shared Redis Streams config (tyk:traffic, tyk:candidates, tyk:incidents)
│   ├── streaming.py             # [1] Postgres -> Redis Stream ingester
│   ├── rules.py                 # [2] rule engine (threshold-based)
│   ├── ml_detector.py           # [3] ML detector (EWMA/z-score, novel combos)
│   ├── orchestrator.py          # [4] gathers context, dispatches to analysts
│   ├── agents.py                # [5] 3 LLM analyst personas (LangChain, PROVIDER-switchable)
│   ├── dashboard.py             # [6] read-only status page
│   └── main.py                  # launches all six stages as concurrent asyncio tasks
└── examples/                    # NOT part of the product -- self-contained way to try Argus.
    └── ...                       # see examples/README.md
```
