# Examples — throwaway test harness

**This is not part of the Argus product.** It exists purely so you can
try Argus end to end without having a real Tyk deployment on hand: a
fully self-contained Tyk Gateway + Tyk Pump + Postgres + Redis + a small
demo API, all in one disposable `docker-compose.yml`.

A real customer already runs Tyk Gateway, Redis, and Postgres with Tyk
Pump configured -- they'd point Argus's `.env` at their own existing
setup (see the top-level [`README.md`](../README.md)) and never need
anything in this folder.

## What's in here

| Path | Purpose |
|---|---|
| `docker-compose.yml` | The self-contained stack: `postgres`, `redis`, `tyk-gateway`, `tyk-pump`, `employee-service` |
| `tyk/tyk.conf` | Gateway config, pointed at this stack's own `redis` |
| `tyk/apps/example-api.json` | Sample API, proxies `/example/*` to `https://httpbin.org/*` -- generates real traffic to test against |
| `tyk/apps/employee-api.json` | A second sample API in front of `employee-service`, demonstrating a rate-limited POST endpoint |
| `pump/pump.conf` | Tyk Pump config, writes analytics into this stack's own `postgres` (`tyk_analytics` database) |
| `postgres-init/` | Creates the second `employees` database on first startup |
| `employee-service/` | Minimal FastAPI CRUD demo API, backing `employee-api.json` |

## Use it

```sh
cd examples
docker compose up -d --build
```

This publishes:

- **`http://localhost:8080`** -- the example Tyk Gateway
- **`http://localhost:8083/health`** -- Tyk Pump's health check
- **`localhost:5433`** -- Postgres (so a separately-running Argus, in its
  own compose project, can reach it -- see below)

Generate some traffic:

```sh
for i in $(seq 1 20); do curl -s -o /dev/null http://localhost:8080/example/get; done
curl -s -o /dev/null http://localhost:8080/example/status/500
```

Then, from the repo root, point Argus at this stack's Postgres and start
it (the root `.env.example` already has the matching values commented in
as a starting point -- `POSTGRES_HOST=host.docker.internal`,
`POSTGRES_PORT=5433`, `POSTGRES_USER=tyk`, `POSTGRES_PASSWORD=tyk`,
`POSTGRES_DB=tyk_analytics`):

```sh
cd ..
docker compose up -d --build
```

Argus and this examples stack are deliberately **separate compose
projects on separate Docker networks** -- reaching Postgres via the
published host port (rather than sharing a network) mirrors how a real
customer's Postgres is reachable: somewhere on the network, not
necessarily co-located with Argus's own containers.

## Trigger an incident

```sh
for i in $(seq 1 15); do curl -s -o /dev/null http://localhost:8080/example/status/401; done
```

15 requests well over the default `auth_fail_burst` threshold (5 in 60s).
Watch `docker compose logs -f argus` (from the repo root) or the
dashboard at `http://localhost:8090` for the resulting incident. Full
walkthrough of what happens in between:
[`../argus/README.md`](../argus/README.md) and
[`../docs/AGENTIC_ARCHITECTURE.md`](../docs/AGENTIC_ARCHITECTURE.md).

## Tear down

```sh
docker compose down        # keep the Postgres volume (traffic history persists)
docker compose down -v     # also wipe it
```
