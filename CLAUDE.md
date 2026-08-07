# Working in this repo

Argus is a monitoring/AI-incident product for Tyk API Gateway. Full
architecture, env vars, and diagrams live in `README.md`,
`docs/ARCHITECTURE.md`, `docs/AGENTIC_ARCHITECTURE.md`, and
`argus/README.md` -- read those for how the system works. This file is
only the operational conventions for working in the repo itself, since
those aren't written down anywhere else.

## Safety

- **Never run curl (or anything that generates live traffic) against the
  Tyk gateway, the examples/ stack, or any customer-facing endpoint
  without the user present.** Hand them the command to run themselves
  instead. Read-only checks against Argus's own newly-built routes
  (e.g. confirming a new dashboard route returns 200) are fine.
- Docker container lifecycle commands (`compose up/down/logs/ps`) are
  fine to run directly -- they're local and reversible.
- `.env` holds real secrets (Postgres password, LLM API keys,
  `POLICY_ADMIN_TOKEN`) and is gitignored. Never commit it. After any
  `git add -A`, check `git status` before committing to confirm it
  didn't sneak in.
- Git: only commit when asked, and only push when asked separately --
  an approval to commit is not an approval to push. Always create new
  commits, never amend. Never force-push.

## Repo shape

- `argus/` is the shipped product (two containers: `argus` + bundled
  `argus-redis`). `examples/` is a throwaway, self-contained
  Tyk+Postgres+Redis test harness -- not part of the product, safe to
  tear down/rebuild freely.
- The dashboard (`argus/dashboard/`) is a 6th asyncio task in the same
  `argus` container, not a separate service.
- Argus's own Redis (`argus-redis`) is never the same Redis the
  customer's Tyk Gateway uses -- don't conflate the two when reasoning
  about connectivity.
- `/policy` (custom detection rules) is a real write path gated behind
  `POLICY_ADMIN_TOKEN`, disabled by default. Treat changes to
  `argus/policy.py` as security-relevant, not cosmetic -- it can affect
  what incidents get detected at all.

## Testing a change end to end

```sh
cd examples && docker compose up -d --build   # throwaway Tyk+Postgres+Redis stack
cd .. && docker compose up -d --build         # argus, pointed at it via .env
```

Full trigger-an-incident recipe: `examples/README.md`. After editing
Python in `argus/`, rebuild just that service: `docker compose up -d
--build argus`, then check `docker compose logs argus --tail 20` for a
clean startup line from all five pipeline stages plus the dashboard.
