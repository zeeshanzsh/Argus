<p align="center">
  <img src="argus/dashboard/images/argus-logo-header.png" alt="Argus" width="360">
</p>

<h1 align="center">AI Traffic Monitoring for Tyk API Gateway</h1>

## The problem

Something breaks in production. An API starts throwing errors, getting
hammered by one IP, or someone's guessing passwords against your login
endpoint. Right now, someone has to *notice* — staring at a dashboard or
waiting for a customer to complain — then dig through raw logs to work
out what actually happened and why.

## The solution

Argus watches your Tyk Gateway's traffic in the background. When
something actually looks wrong, it has an AI investigate and hand you a
plain-English answer: **what happened, why it happened, and what to do
about it** — instead of a wall of logs for you to decode yourself.

```mermaid
flowchart LR
    A["Traffic through<br/>your Tyk Gateway"] --> B{"Argus is<br/>watching"}
    B -->|"looks normal"| C["...stays quiet.<br/>No noise, no alerts."]
    B -->|"looks wrong"| D["AI investigates:<br/>what, why, what to do"]
    D --> E["Dashboard shows one<br/>plain-English incident"]
```

**The important part: ordinary traffic never reaches the AI.** A rule
engine and a statistical detector filter everything first — the AI is
only ever called on the handful of things that actually tripped a rule,
so you get signal, not noise, and you're not paying for an AI call on
every request.

Want the full mechanics — every rule, every threshold, exactly what
context the AI sees before it answers? [`docs/AGENTIC_ARCHITECTURE.md`](docs/AGENTIC_ARCHITECTURE.md).

## See it in action

<p align="center">
  <img src="docs/argus-dashboard-demo.gif" alt="Argus dashboard walkthrough: incident tiles and traffic chart, the incident list, an incident expanded to show explanation / root cause / suggested action, and the /policy page for custom rules" width="800">
</p>

Real incidents from a live run: the dashboard's severity tiles and traffic
chart, the incident list, one incident expanded to show what the AI
actually produces (explanation, root cause, suggested action), and the
`/policy` page for defining your own detection rules.

## How is this different from Grafana or a typical monitoring tool?

The short version: **Grafana shows you data, Argus explains it.**

| | Grafana / typical monitoring | Argus |
|---|---|---|
| **What you get on an anomaly** | A chart crossing a threshold, or an alert like "error rate > 20%" | A written incident: what happened, **why** (root cause), and what to do about it |
| **Who does the interpretation** | You — someone has to look at the graph and reason about it | An AI, automatically, per incident |
| **Detection setup** | You build the dashboards, queries, and alert rules yourself for everything you care about | Six detectors ship built-in (auth bursts, 5xx spikes, IP abuse, latency spikes, plus two statistical ones) — covered before you write a single rule |
| **Catches the unknown-unknowns?** | Only if you thought to query for it | Yes — a lightweight ML detector flags statistical drift and never-seen-before `(method, path)` combos nobody wrote a rule for |
| **Context around an incident** | None — a threshold breach is just a number | Correlates the trigger against recent deploys, the API's own Tyk definition, and surrounding traffic metrics, then cites the specific one that explains it |
| **Cost/noise model** | Every alert fires; volume scales with how noisy your thresholds are | Detection is free and runs on every request; the expensive AI call only fires on what's actually flagged, and is rate-capped per rule |
| **Domain awareness** | Generic time-series tool — doesn't know what an "API" or "auth failure" is unless you encode that yourself | Purpose-built for Tyk Gateway traffic — understands APIs, endpoints, and auth semantics natively |

Where Grafana still wins: general infrastructure visualization, ad-hoc
querying across many data sources, long-term trend dashboards,
CPU/memory/disk — none of that is Argus's job. Argus is narrow on
purpose: **API traffic anomaly → triaged incident**, not a general
observability platform. Think of it less as a Grafana replacement and
more as the on-call engineer who reads the dashboards for you and writes
the incident summary.

## Before you start

Argus is the monitoring layer, not the gateway itself — it plugs into
infrastructure you already run. You need:

| You need | Why |
|---|---|
| **Tyk Gateway** + **Tyk Pump** writing to **Postgres** | Argus reads the analytics table Pump already fills — nothing to install here, just read access |
| **Redis** | Argus's own scratch space for its pipeline. Bundled automatically — nothing to set up |
| An **OpenAI** or **Anthropic** API key | Powers the AI that explains incidents |

No Tyk deployment to test against yet? [`examples/`](examples/) spins up
a disposable, self-contained Tyk + Redis + Postgres stack so you can try
Argus end to end without touching anything real.

## Quick start

```sh
cp .env.example .env      # fill in your Postgres details + an LLM API key
docker compose up -d --build
```

That's it — two containers come up (`argus-redis`, internal only, and
`argus`, the pipeline + dashboard). Open
**http://localhost:8090** and you'll see traffic volume, rule trip
counts, and — once something actually trips — incidents with a
**severity**, **root cause**, and a **suggested fix**.

Full verification steps, and what to do if nothing shows up:
[`argus/README.md`](argus/README.md#try-it).

## Project structure

```
TYK_GW/
├── docker-compose.yml       # the product: two containers, argus-redis + argus
├── .env.example             # every setting you can configure, documented
├── deployments.log          # optional: recent deploys, so the AI can cite "this is probably from that"
│
├── argus/                   # ← the product itself
│   ├── README.md            #   full pipeline walkthrough + every env var
│   ├── streaming.py         #   reads your Postgres analytics table
│   ├── rules.py             #   fixed threshold rules (auth bursts, 5xx spikes, ...)
│   ├── ml_detector.py       #   catches statistical outliers the fixed rules miss
│   ├── policy.py            #   your own custom rules, defined from the dashboard
│   ├── orchestrator.py      #   gathers context, calls the AI exactly once per flagged event
│   │
│   ├── agents/              #   the AI analysts (works with OpenAI or Anthropic)
│   │   └── __init__.py
│   │
│   └── dashboard/           #   the web UI you actually look at
│       ├── __init__.py
│       └── images/          #     logo + branding assets
│
├── examples/                 # a disposable Tyk+Postgres+Redis stack, for trying Argus risk-free
│
└── docs/                     # ← every deep-dive doc (+ media) lives here
    ├── ARCHITECTURE.md       #   how the pieces connect, in diagrams
    ├── AGENTIC_ARCHITECTURE.md  # exactly how the AI reasons through an incident
    ├── policy-admin-guide.pdf   # plain-language guide to writing custom rules
    └── argus-dashboard-demo.gif # the dashboard walkthrough shown above
```

**Rule of thumb for where to look:** this file gets you running.
`argus/README.md` explains what each moving part does and every setting
you can tune. Everything in `docs/` is for "I want to see the actual data
flow, with diagrams."

## A few things worth knowing

- **Writing your own detection rules?** The `/policy` page in the
  dashboard lets you define custom rules without touching code — see
  `docs/policy-admin-guide.pdf` for a plain-language walkthrough with
  worked examples.
- **Want the AI to know about your recent deploys?** Append a line to
  `deployments.log` (`<timestamp> | <what you did>`) whenever you ship —
  Argus checks the last 24h of entries and will cite a specific one when
  it explains an incident.
- **Alerting today is dashboard + logs only** — no Slack/PagerDuty
  webhook out of the box yet. There's one obvious place to add it
  (`orchestrator.py`, right after an incident is written) once you're
  happy with detection quality.

## Something not working?

```sh
docker compose ps                # both containers should say "Up"
docker compose logs -f argus     # all pipeline stages log a startup line
```

If containers are up but nothing ever shows on the dashboard, Argus is
probably reading the wrong columns from your analytics table (Tyk Pump's
column names vary by version) — see the troubleshooting section in
[`argus/README.md`](argus/README.md#try-it) for the one command that
checks it.
