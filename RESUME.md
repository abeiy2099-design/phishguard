# RESUME

Current state of the build. Plan: [docs/PLAN.md](docs/PLAN.md).

- **Phase 1 (skeleton): done** (2026-11-28). Compose stack (Postgres 16, Redis, FastAPI, ARQ worker, Next.js),
  `/healthz`, migration 0001, dev-only ping round trip, dark console shell, pytest (6) + web smoke test.
- **Phase 2 (authentication): done** (2026-11-28). Invite-only sign-up (first user = admin), argon2id,
  server-side sessions, CSRF double-submit, TOTP with encrypted secrets + recovery codes, Redis rate limits and
  account lockout, security headers on API and web. 35 API tests.
- **Phase 3 (analysis engine): done** (2026-11-29). `POST/GET /api/analyses` (owner-only, 5 MB, rate limited),
  ARQ `analyze` job, stdlib parser, 6 rule-check groups, RDAP age + MX lookups, optional URLhaus feed, score 0-100
  with low/medium/high bands, 6 synthetic fixtures + recorded lookups for DEMO_MODE. 85 API tests.
- **Phase 4 (Claude verdict): done** (2026-11-29). anthropic 2.14.0, `claude-sonnet-5-5` at effort medium with
  server-side refusal fallback, structured output (Pydantic), cached system prompt, email fenced in a per-request
  random tag, reasons limited to known signal ids, rules hold a floor (high rules + AI "safe" = suspicious),
  7-day Redis cache per message, per-user daily limit, rules-only fallback on any API problem, demo-mode sample
  verdicts, new `lang.ai_instructions` rule and injection fixture. 116 API tests (fake client).
  Real-model eval (`scripts/eval_verdicts.py --spend`, run once on 2026-11-29, $0.06): 6/7. The parcel fixture
  came back `phishing` instead of the expected `suspicious`.
- **Phase 5 (console, Gmail, data rights, legal): done** (2026-11-29). Console list/new/detail/settings (checked at
  375 and 1280 px), Gmail read-only import (OAuth + PKCE, mocked tests), data export, account deletion, per-analysis
  delete, nightly retention purge, Privacy/Terms/Refund/Cookie pages adapted from the master legal set, footer links
  and company line, consent line under sign-up, no cookie banner (essential cookies only). 133 API tests.
- **Phase 6 (hardening, docs, release candidate): done** (2026-11-29). All Python deps updated (pip-audit clean;
  was 28 advisories), npm audit clean via a postcss override, nonce-based CSP, read-only non-root containers with
  no capabilities, `tests` compose service, public-route and regex-timing tests (135 API tests), docs (architecture,
  threat model, adding a check, Ubuntu + Caddy deploy guide), `deploy/compose.prod.yml`, demo seed command, README
  with screenshots. A fresh clone with no `.env` builds, runs, seeds and passes all tests. Tagged `v0.1.0` locally.
- **Deployed** (2026-11-29) at https://phishguard.jenatechs.us on a single VPS behind the existing nginx (`deploy/compose.nginx.yml`, certbot TLS), images built locally and loaded over SSH. Nightly `pg_dump`, kept 14 days.
- **Phase 7 (public face): done** (2026-11-29). Landing page with a free check (in memory only, 5 per visitor per day, 30 Claude calls a day shared), read-only demo of the 7 samples, About page, footer credit, privacy and terms updated. 143 API tests.
- **Phase 8 (detection depth): done** (2026-11-29, v0.3.1). Prompted by a header that PhishGuard called safe while VirusTotal and MXToolbox said suspicious. SPF/DKIM/DMARC also from Received-SPF and ARC (gaps only), DKIM alignment, originating IP from the Received chain, header anomalies (missing, future date, bulk mailer, Message-ID domain, headers only), DNS blocklists (Spamhaus ZEN/DBL queried at their own nameservers, SpamCop via resolver), "safe" only with a low score and no medium/high signal, "What we checked" table. 181 API tests.
- **Phase 9 (sender check): done** (2026-11-29, v0.4.0 live; Claude verdicts turned on with a 30-a-day public cap; GitHub repo made public). New "Check a sender" tab on the home page: enter an address or domain, get MX, SPF (follows one redirect=), DMARC (subdomains fall back to the org policy), DKIM at common selectors, domain age, Spamhaus DBL and lookalike checks with a Healthy / Needs attention / High risk grade. `POST /api/check/sender`, 20 per IP per day, DNS only, nothing stored, never emails the address. 204 API tests.
- **Next:** nothing planned. Not pushed or deployed. Open choices: GitHub repo, demo deployment, the parcel fixture's
  expected verdict, the default model.

Known follow-ups:
- Legal pages: lawyer review of the master set is still pending; they're a template, not legal advice.
- Gmail's gmail.readonly scope is "restricted": public use needs Google app verification. Until then only test users
  added on the OAuth consent screen can connect.
- Operator details for the footer and legal pages live in web/src/lib/operator.ts (Docker build doesn't pass
  NEXT_PUBLIC_OPERATOR_* through).
- The admin can't delete their account while other accounts exist (no admin hand-over feature yet).
- ANTHROPIC_API_KEY is passed through from the host's user environment by Docker Compose; DEMO_MODE=true keeps it unused.
- The system prompt is shorter than the minimum cacheable prefix, so the cache_control on it likely has no effect yet;
  check `usage.cache_read_input_tokens` once real traffic runs.
- Decide whether the parcel fixture should expect `phishing` (Claude's call) or stay `suspicious`.
- The web "New analysis" page is still a placeholder; the submit form and result views are Phase 5.
- `org_domain()` approximates registrable domains without the public suffix list; fine for scoring only.
- HSTS is left to the TLS reverse proxy (Caddy) in the deploy guide; set TRUSTED_PROXY_HOPS=1 there.
- Expired session rows are only pruned per user at login; add a cleanup job with retention (Phase 5).
- `web/package.json` overrides postcss to 8.5.34 for Next 15's bundled copy; drop the override when moving to Next 16.
- Without a proxy (TRUSTED_PROXY_HOPS=0) the per-IP login limit is shared by everyone; production uses Caddy + hops=1.
