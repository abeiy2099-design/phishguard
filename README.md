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

## Tests

With the stack running:

```bash
docker compose run --rm api sh -c "pip install --user -q --no-warn-script-location -r requirements-dev.txt && python -m pytest"
node web/scripts/smoke.mjs
```

The API tests create and drop their own `<db>_test` database; your data is not touched.

## Layout

| Path | What |
|------|------|
| `api/` | FastAPI app, Alembic migrations, ARQ worker (same image) |
| `web/` | Next.js analyst console (http://127.0.0.1:3000) |
| `api/fixtures/` | Synthetic emails and recorded lookups used by tests and demo mode |
| `docs/` | Plan and design notes |

## License

MIT. See [LICENSE](LICENSE).
