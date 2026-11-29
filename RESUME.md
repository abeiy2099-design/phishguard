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
- **Next: Phase 5 (analyst console, Gmail, data rights, legal pages).**

Known follow-ups:
- ANTHROPIC_API_KEY is passed through from the host's user environment by Docker Compose; DEMO_MODE=true keeps it unused.
- The system prompt is shorter than the minimum cacheable prefix, so the cache_control on it likely has no effect yet;
  check `usage.cache_read_input_tokens` once real traffic runs.
- Decide whether the parcel fixture should expect `phishing` (Claude's call) or stay `suspicious`.
- The web "New analysis" page is still a placeholder; the submit form and result views are Phase 5.
- `org_domain()` approximates registrable domains without the public suffix list; fine for scoring only.
- Live mode sends sender/link domains to rdap.org and DNS, and link hosts to abuse.ch when a key is set; say so in the privacy policy (Phase 5).
- Web CSP allows 'unsafe-inline' scripts (Next bootstrap scripts); move to nonces in Phase 6.
- HSTS is left to the TLS reverse proxy (Caddy) in the deploy guide; set TRUSTED_PROXY_HOPS=1 there.
- Expired session rows are only pruned per user at login; add a cleanup job with retention (Phase 5).
- `npm audit`: Next 15 bundles a PostCSS with advisories that only affect processing untrusted CSS; the fix needs Next 16. Review in Phase 6.
