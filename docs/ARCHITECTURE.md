# Architecture

PhishGuard is five containers on one Docker network. Only the web app is reachable from outside (and in production,
only through Caddy).

```mermaid
flowchart LR
    browser([Analyst's browser]) -->|HTTPS| caddy[Caddy<br/>TLS, HSTS]
    caddy --> web[web<br/>Next.js console]
    web -->|"/api/* rewrite"| api[api<br/>FastAPI]
    api --> db[(Postgres 16)]
    api -->|enqueue| redis[(Redis)]
    worker[worker<br/>ARQ] -->|jobs| redis
    worker --> db
    worker -.->|domain names| rdap[RDAP / DNS]
    worker -.->|"link hosts (optional)"| urlhaus[abuse.ch URLhaus]
    worker -.->|"email text + facts (optional)"| claude[Anthropic API]
    api -.->|"read-only (optional)"| gmail[Gmail API]
```

Dotted lines are outbound calls that are off in `DEMO_MODE` or until configured.

## Request path

The browser only ever talks to the web app's origin. `next.config.ts` rewrites `/api/*` to the API container, so the
session cookie is first-party and the CSRF cookie can be read by the page. Next.js middleware does two things: it
sends signed-out visitors to `/login` (a cheap cookie-presence check; the API validates the session on every call), and
it sets a Content Security Policy with a fresh nonce on every page.

## Analysing an email

1. `POST /api/analyses` (or `POST /api/gmail/import`) validates the size and that the bytes look like an email, stores
   the raw message in `analyses.raw_message`, and queues an `analyze` job in Redis. The response is `202` with the id.
2. The worker parses the message with Python's `email` package (`app/analysis/parse.py`). Attachments are recorded by
   name, type, size and SHA-256 only. HTML is reduced to visible text and `<a href>` pairs; nothing is rendered or
   fetched.
3. Rule checks (`app/analysis/signals.py`) are pure functions that each return `Signal`s with points. Live lookups
   (`live.py`) add domain age and MX records; feeds (`feeds.py`) add threat-list hits. Points add up to a 0-100 score
   with `low` / `medium` / `high` bands (`engine.py`).
4. `verdict.py` asks Claude for a second opinion (structured output, untrusted text fenced, reasons limited to known
   signal ids), then `combine()` produces the final verdict. The rules keep a floor: a high rule score can't end up
   "safe".
5. The worker writes the result JSON, score, band and verdict to the row. The console polls until the status is `done`.

## Public pages

The landing page, `/demo` and `/about` need no account. The demo reads `GET /api/demo/analyses`, which analyzes the
sample emails in `api/fixtures/` once per process in demo mode (recorded lookups and verdicts) and never touches the
database. The free check on the landing page calls `POST /api/check`, which runs the same engine inside the request
and returns the result without storing it (`app/public.py`).

## Data model

| Table | Holds |
|-------|-------|
| `users` | email, argon2id hash, admin flag, encrypted TOTP secret |
| `sessions` | SHA-256 of each session token, expiry |
| `invites` | SHA-256 of the invite token, invited email, expiry, used-at |
| `recovery_codes` | SHA-256 of each two-factor recovery code |
| `analyses` | raw message, result JSON, score, band, verdict, timestamps |
| `gmail_accounts` | Gmail address and encrypted refresh token |

Migrations live in `api/alembic/versions` and run when the API container starts. A nightly ARQ cron job deletes
analyses older than `RETENTION_DAYS`, expired sessions and old invites.

## Where things live

| Path | What |
|------|------|
| `api/app/auth.py` | registration, login, sessions, TOTP, invites |
| `api/app/middleware.py` | CSRF check, request size cap, security headers |
| `api/app/ratelimit.py` | Redis counters and lockouts |
| `api/app/analyses.py` | submit, list, read, delete |
| `api/app/analysis/` | parser, rule checks, lookups, feeds, Claude verdict |
| `api/app/account.py` | export, account deletion, retention purge |
| `api/app/gmail.py` | Gmail OAuth and import |
| `api/fixtures/` | sample emails and recorded lookups for tests and demo mode |
| `web/src/app/` | console pages and legal pages |
| `deploy/` | production compose override and Caddyfile |
