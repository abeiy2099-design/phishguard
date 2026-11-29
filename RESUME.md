# RESUME

Current state of the build. Plan: [docs/PLAN.md](docs/PLAN.md).

- **Phase 1 (skeleton): done** (2026-11-28). Compose stack (Postgres 16, Redis, FastAPI, ARQ worker, Next.js),
  `/healthz`, migration 0001, dev-only ping round trip, dark console shell, pytest (6) + web smoke test.
- **Phase 2 (authentication): done** (2026-11-28). Invite-only sign-up (first user = admin), argon2id,
  server-side sessions, CSRF double-submit, TOTP with encrypted secrets + recovery codes, Redis rate limits and
  account lockout, security headers on API and web. 35 API tests.
- **Next: Phase 3 (analysis engine).**

Known follow-ups:
- Web CSP allows 'unsafe-inline' scripts (Next bootstrap scripts); move to nonces in Phase 6.
- HSTS is left to the TLS reverse proxy (Caddy) in the deploy guide; set TRUSTED_PROXY_HOPS=1 there.
- Expired session rows are only pruned per user at login; add a cleanup job with retention (Phase 5).
- `npm audit`: Next 15 bundles a PostCSS with advisories that only affect processing untrusted CSS; the fix needs Next 16. Review in Phase 6.
- `/api/debug/ping` is unauthenticated and dev/test only; remove in Phase 3.
