# PhishGuard

A self-hosted console for triaging suspicious email. Paste the raw source, upload an `.eml` file or pick a message from
Gmail. PhishGuard runs rule checks on the headers, links and attachments, asks Claude for a second opinion, and tells the
analyst what it found and what to do next.

![Analysis of a fake DocuSign email with hidden instructions aimed at AI tools](docs/screenshots/analysis-detail.png)

## What it checks

- **Sender authentication**: SPF, DKIM and DMARC results from the receiving server.
- **Sender tricks**: replies routed to another domain, a fake address in the display name, brand names used by
  unrelated senders.
- **Lookalike domains**: swapped characters (`paypa1`), one-letter typos, punycode.
- **Links**: text that shows one site but points to another, bare IP addresses, URL shorteners, high-abuse domain
  endings, misleading `user@host` links.
- **Language**: pressure to act fast, requests for passwords or payment details, and hidden text aimed at AI tools.
- **Attachments**: executables, macro documents, disguised file types (`invoice.pdf.html`), archives. Recorded by name
  and hash only, never opened.
- **Live lookups**: how old each domain is (RDAP) and whether the sender's domain receives mail, plus an optional
  URLhaus threat-list check.

Each check adds points toward a 0-100 score. Claude then weighs the signals and the message text, and each reason it
gives must point to a real signal. If the rules say high risk and Claude says safe, the result is held at "suspicious".

| Analyses | Phone |
|----------|-------|
| ![Analyses list](docs/screenshots/analyses.png) | ![Analyses on a phone](docs/screenshots/analyses-mobile.png) |

## Try it

You need Docker with Compose.

```bash
cp .env.example .env      # then set POSTGRES_PASSWORD
docker compose up --build
```

Open <http://127.0.0.1:3000> and create the first account; it becomes the admin. Then load the sample emails:

```bash
docker compose exec api python -m scripts.seed_demo you@example.com
```

`DEMO_MODE=true` is the default. In demo mode nothing leaves your machine: domain lookups and AI verdicts come from
recorded samples in `api/fixtures/`, so you don't need any API keys.

## Turning on the real checks

Set `DEMO_MODE=false` in `.env` and restart. Domain ages then come from RDAP and mail records from DNS.

- **AI verdicts**: set `ANTHROPIC_API_KEY`. The model is `CLAUDE_MODEL` (default `claude-sonnet-5-5`) at
  `CLAUDE_EFFORT=medium`. Verdicts are cached per message for 7 days and limited per user per day
  (`CLAUDE_DAILY_LIMIT`). Without a key, or if Claude is unavailable or declines, the rule score decides on its own.
  Docker Compose passes `ANTHROPIC_API_KEY` through from your shell environment if `.env` doesn't set it.
- **URLhaus**: set `URLHAUS_AUTH_KEY` (free from abuse.ch).
- **Gmail import**: create a Google Cloud OAuth client of type "Web application", add
  `{PUBLIC_BASE_URL}/api/gmail/callback` as a redirect URI, and set `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET`.
  PhishGuard asks only for `gmail.readonly` and reads a full message only when the user picks it. Until Google
  verifies the app for that restricted scope, only test users on the consent screen can connect.

## Security

PhishGuard treats every email as hostile. Highlights:

- Invite-only accounts, argon2id passwords, server-side sessions, CSRF tokens, optional two-factor sign-in with
  recovery codes, and rate limits with account lockout.
- Users only ever see their own analyses. A test pins the short list of public API routes.
- Email text sent to Claude is fenced off as untrusted, and hidden instructions to AI tools are flagged as phishing.
- A Content Security Policy with per-request nonces; app containers run read-only, as non-root, with no Linux
  capabilities.
- Data rights built in: export everything, delete an analysis or the whole account, automatic deletion after 90 days.

Read [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for the full list, including the known gaps.

## Deploying

[docs/DEPLOY.md](docs/DEPLOY.md) walks through an Ubuntu server with Caddy for HTTPS, using
`deploy/compose.prod.yml`. The footer and legal pages name the operator: change `web/src/lib/operator.ts` to your own
details and have `web/src/content/legal.ts` reviewed for your situation. The legal pages are a template, not legal
advice.

## Development

| Path | What |
|------|------|
| `api/` | FastAPI app, Alembic migrations, ARQ worker |
| `api/app/analysis/` | parser, rule checks, lookups, feeds, Claude verdict |
| `api/fixtures/` | sample emails and recorded lookups for tests and demo mode |
| `web/` | Next.js console and legal pages |
| `deploy/` | production compose override and Caddyfile |
| `docs/` | [architecture](docs/ARCHITECTURE.md), [threat model](docs/THREAT_MODEL.md), [adding a rule check](docs/ADDING_A_SIGNAL.md), [deployment](docs/DEPLOY.md) |

Run the tests with the stack up:

```bash
docker compose run --rm tests     # API tests; they use their own database and never call Claude
node web/scripts/smoke.mjs        # web smoke test
```

To check real Claude verdicts against the sample emails (paid, about $0.06 a run on `claude-sonnet-5-5`):

```bash
docker compose run --rm tests python -m scripts.eval_verdicts --spend
```

## License

MIT. See [LICENSE](LICENSE).
