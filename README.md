# PhishGuard

Self-hosted phishing email analysis. Submit a suspicious email, get rule-based signals plus a Claude verdict
that explains which signals it relied on.

> Work in progress. See [docs/PLAN.md](docs/PLAN.md) for the build plan.

## Run it locally

Requires Docker with Compose.

```bash
cp .env.example .env      # then set POSTGRES_PASSWORD
docker compose up --build
```

- Console: http://127.0.0.1:3000
- API: http://127.0.0.1:8000/healthz
- API docs (development only): http://127.0.0.1:8000/docs

With `DEMO_MODE=true` (the default) nothing calls the internet or Claude, so no API keys are needed.

## Gmail import (optional)

1. In Google Cloud, create an OAuth client of type "Web application".
2. Add `{PUBLIC_BASE_URL}/api/gmail/callback` (for example `http://127.0.0.1:3000/api/gmail/callback`) as an authorized redirect URI.
3. Set `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET` and `PUBLIC_BASE_URL` in `.env`, then restart.

PhishGuard asks only for `gmail.readonly` and reads a full message only when the user picks it. Google treats that
scope as restricted: until the app passes Google's verification, only test users added on the consent screen can connect.

## Running your own copy

The footer and legal pages name the operator. Change the defaults in `web/src/lib/operator.ts` to your own details,
and have the policies in `web/src/content/legal.ts` reviewed for your situation. They're a template, not legal advice.

## Tests

With the stack running:

```bash
docker compose run --rm api sh -c "pip install --user -q --no-warn-script-location -r requirements-dev.txt && python -m pytest"
node web/scripts/smoke.mjs
```

The API tests create and drop their own `<db>_test` database; your data is not touched. They never call Claude.

To check the real Claude verdicts against the fixtures (paid, about $0.06 per run):

```bash
docker compose run --rm api python -m scripts.eval_verdicts --spend
```

## Claude verdicts

With `DEMO_MODE=false` and `ANTHROPIC_API_KEY` set, each new message gets a second opinion from Claude
(`CLAUDE_MODEL`, default `claude-sonnet-5-5`). Docker Compose passes `ANTHROPIC_API_KEY` through from your shell
environment if `.env` doesn't set it. Verdicts are cached per message for 7 days and limited per user per day
(`CLAUDE_DAILY_LIMIT`). If Claude is off, unavailable or declines, the rule score decides on its own.

## Layout

| Path | What |
|------|------|
| `api/` | FastAPI app, Alembic migrations, ARQ worker (same image) |
| `web/` | Next.js analyst console (http://127.0.0.1:3000) |
| `api/fixtures/` | Synthetic emails and recorded lookups used by tests and demo mode |
| `docs/` | Plan and design notes |

## License

MIT. See [LICENSE](LICENSE).
