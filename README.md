# Argus — AI Traffic Monitoring for Tyk API Gateway

Argus watches everything flowing through your Tyk Gateway and uses an LLM
to explain and triage the anomalies that actually matter — not
everything, on a timer, whether anything happened or not. A streaming
engine ingests traffic, a rule engine and a statistical detector flag
what's actually unusual, and only then does an orchestrator gather
context and call an LLM specialist to explain root cause and recommend a
fix. Ordinary traffic never reaches the LLM.

**How the AI monitoring actually reasons, with diagrams:**
[`AGENTIC_ARCHITECTURE.md`](AGENTIC_ARCHITECTURE.md).

## Prerequisites

Argus is the monitoring layer, not the gateway — it plugs into
infrastructure you already run:

- **Tyk Gateway**, with **Tyk Pump**'s SQL backend configured and writing
  analytics into a **Postgres** table. Argus only needs read access to
  that table.
- **Redis** — for Argus's own internal pipeline state. Argus bundles a
  small dedicated instance by default (nothing to set up), or point it at
  your own Redis if you'd rather. Either way this is entirely separate
  from your Tyk Gateway's own Redis — Argus never touches that directly.
- An API key for **OpenAI** or **Anthropic** (whichever you set
  `PROVIDER` to).

Don't have a Tyk deployment handy to test against? See
[`examples/`](examples/) — a throwaway, fully self-contained
Tyk+Redis+Postgres stack for trying Argus end to end.

## Install

1. Copy the env template and fill in real values:

   ```sh
   cp .env.example .env
   ```

   At minimum: `POSTGRES_HOST`/`POSTGRES_PORT`/`POSTGRES_USER`/
   `POSTGRES_PASSWORD`/`POSTGRES_DB` (or a single `DATABASE_URL`) pointing
   at your Tyk Pump analytics database, `ANALYTICS_TABLE` if it's not
   named `tyk_analytics`, and `PROVIDER` + the matching `OPENAI_API_KEY`
   or `ANTHROPIC_API_KEY`.

2. Start it:

   ```sh
   docker compose up -d --build
   ```

   This brings up two containers:

   - `argus-redis` — bundled Redis, internal pipeline state only.
   - `argus` — the monitoring pipeline (streaming engine, rule engine, ML
     detector, orchestrator, LLM analyst agents) and the dashboard, on
     `http://localhost:${DASHBOARD_PORT:-8090}`.

No database setup step is needed — Argus only reads from the analytics
table your existing Tyk Pump already writes to.

## What you get

Open the dashboard to see traffic volume, rule/detector trip counts, and
recent incidents — each with **severity**, the **rule** and **API** that
triggered it, a **root cause**, and a **suggested fix**. Full detail on
every stage of the pipeline, every tunable threshold, and exactly how an
LLM agent learns what a rule detected: [`argus/README.md`](argus/README.md).

## Correlate against your own Tyk API definitions (optional)

By default Argus's incident context includes traffic metrics, recent
entries from `deployments.log`, and this repo's own architecture docs —
but not your API definitions, since Argus doesn't have access to them by
default. To include the affected API's own Tyk definition in incident
context, mount a directory of your Tyk API definition JSON files into the
container and set `TYK_API_DEFINITIONS_DIR` to the mounted path in
`docker-compose.yml`. Leave it unset to skip this — everything else works
fine without it.

## Recording deployments (optional, improves root-cause accuracy)

Append a line to `deployments.log` whenever you deploy or change
something — `<ISO8601 timestamp> | <description>`. The orchestrator
checks the last 24h of entries when reasoning about an incident, and an
agent will cite a specific entry when it explains what happened. This is
a plain file (bind-mounted, not baked into the image) so your own deploy
tooling can append to it directly.

## Verify end to end

1. **Containers up:**

   ```sh
   docker compose ps
   ```

   You should see `argus-redis` and `argus`, both `Up`.

2. **Confirm Argus can see your analytics data** — check the dashboard's
   pipeline-depth tiles, or the logs:

   ```sh
   docker compose logs -f argus
   ```

   All five pipeline stages log a startup line. On ordinary traffic you
   should see **nothing further** — that's the point, the LLM is only
   called when the rule engine or ML detector actually flags something.

3. **If nothing shows up**, confirm Argus resolved your table's column
   names correctly:

   ```sh
   psql "$DATABASE_URL" -c '\d '"$ANALYTICS_TABLE"
   ```

   `argus/db.py` resolves column names defensively across Tyk Pump
   versions, but if yours differs from what it expects, adjust
   `FIELD_CANDIDATES` in `argus/db.py`.

## Notes

- **Alerting is dashboard + logs only right now.** The end of
  `orchestrator.py:run` (right after the incident is written to
  `tyk:incidents`) is the natural place to add a webhook call — Slack,
  PagerDuty, your own incident system — once you're happy with detection
  quality.
- Full architecture, every env var, and the rule → evidence → LLM data
  flow: [`ARCHITECTURE.md`](ARCHITECTURE.md),
  [`AGENTIC_ARCHITECTURE.md`](AGENTIC_ARCHITECTURE.md),
  [`argus/README.md`](argus/README.md).
