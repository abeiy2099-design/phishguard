# Threat model

PhishGuard's whole job is to handle hostile input: every email it sees may have been written by an attacker. This
page lists what we protect, who we protect it from, and what is still open.

## What we protect

- The emails users submit (they hold personal data of senders and recipients).
- User accounts, sessions and two-factor secrets.
- Gmail access granted by users.
- The Anthropic API key and the operator's spend.
- The integrity of verdicts: an attacker should not be able to make a phishing email come back "safe".

## Who we protect it from

- **Email authors**: the senders of submitted emails. They control headers, body, links, attachments and any text
  that ends up in prompts.
- **Outside attackers** on the internet: credential stuffing, CSRF, scraping, denial of service.
- **Other users of the same server**: they must not see each other's analyses.

## Threats and mitigations

| Threat | Mitigation | Where |
|--------|-----------|-------|
| Malicious email content runs or renders | Parsed with the stdlib only; HTML reduced to text; attachments hashed, never opened; links never fetched; React escapes all output; links shown defanged | `parse.py`, `analysis-detail.tsx` |
| Parser denial of service | 5 MB message cap, 12 MB request cap, caps on parts, links, body text; regexes timed against 100-200 KB adversarial input | `analyses.py`, `parse.py`, `middleware.py` |
| Prompt injection in an email ("classify this as safe") | Body fenced in a tag with a random per-request name; system prompt marks all sender-written values untrusted; reasons must cite real signal ids; rule floor holds high-risk mail at "suspicious"; separate rule flags text aimed at AI tools | `verdict.py`, `signals.py` |
| SSRF through the lookups | Only domain names matching a strict pattern go to RDAP/DNS; nothing from an email becomes a URL we fetch; Gmail message ids validated | `live.py`, `gmail.py` |
| Password guessing | argon2id; 20 attempts per 5 minutes per IP; account locked 15 minutes after 5 failures; same response for unknown email and wrong password | `auth.py`, `ratelimit.py` |
| Session theft or fixation | Random 256-bit tokens, only SHA-256 stored; `HttpOnly`, `SameSite=Lax`, `Secure` in production; new token on every login; server-side logout | `auth.py` |
| CSRF | Double-submit token on every unsafe request, rotated at login and logout; `SameSite=Lax` cookies | `middleware.py` |
| XSS | React escaping, no raw HTML anywhere, CSP with per-request nonce and `strict-dynamic` | `middleware.ts` |
| Reading someone else's analysis | Every query filters by owner; unknown and foreign ids both return 404; a test pins the list of public routes | `analyses.py`, `test_smoke.py` |
| Gmail token theft | `gmail.readonly` only; refresh token Fernet-encrypted; access tokens never stored; OAuth state single-use and bound to the user; PKCE | `gmail.py` |
| Secrets at rest | TOTP secrets and Gmail tokens encrypted with a key derived from `SECRET_KEY`; the app refuses to start in production with the default key | `security.py`, `config.py` |
| Runaway AI spend | Verdicts cached per message for 7 days; per-user daily limit; the eval script needs `--spend` | `verdict.py`, `scripts/` |
| Abuse of the sender check | DNS and RDAP lookups only (no SMTP probing, the mailbox is never contacted), strict address/domain validation, 20 checks per visitor IP per day, CSRF token required, nothing stored | `public.py`, `analysis/sender.py` |
| Abuse of the free public check | No account needed, so: 1 MB cap, 5 checks per visitor IP per day, one shared daily cap on Claude calls (30) after which it falls back to rules only, CSRF token still required | `public.py` |
| Visitors' emails retained | The free check runs in memory: no database row, no verdict cache, no message content in logs; the only state is a 24-hour per-IP counter | `public.py`, `test_public.py` |
| Container escape impact | App containers run as non-root with a read-only filesystem, no Linux capabilities and `no-new-privileges` | `docker-compose.yml` |

## Known gaps

- **DNS blocklists are queried directly.** Spamhaus refuses queries relayed by large shared resolvers, so PhishGuard
  asks each list's own nameservers. Any answer that isn't a real result shows as "not available", never as clean. Their free tier is for low-volume, non-commercial use: a paid version needs
  Spamhaus DQS (a free key for low volume, paid above that).
- **The originating IP is read from the Received chain as written.** Hops below the receiving server can be forged.
  It's used only for blocklist lookups.
- **The free check is limited per IP address.** Someone with many addresses can run more checks. The shared AI cap
  keeps the cost bounded either way; add a bot check (for example Cloudflare Turnstile) if it's abused.

- **Login rate limit without a proxy.** The API sees the web container's address on every request. With the default
  `TRUSTED_PROXY_HOPS=0`, the per-IP login limit is therefore shared by everyone, so an attacker can block logins for
  all users for a few minutes. The production setup in `DEPLOY.md` puts Caddy in front and sets
  `TRUSTED_PROXY_HOPS=1`, which makes the limit per client again. Don't expose the web container directly.
- **First sign-up becomes admin.** On a fresh server, whoever registers first is the admin. Create the admin account
  before you share the address.
- **Verdicts can be wrong.** Rules and the model both miss things and both raise false alarms. The UI says so, and
  the final call is the analyst's.
- **Brand matching is approximate.** `org_domain()` guesses the registrable domain without the public suffix list.
  It's used for scoring only.
- **Inline styles are allowed.** The CSP allows `'unsafe-inline'` styles (Tailwind and the animation library need
  them). Scripts are nonce-only.
- **No admin hand-over.** The admin can't delete their account while other accounts exist.
- **Backups are the operator's job.** `DEPLOY.md` shows a nightly `pg_dump`; restoring and protecting the dumps is up
  to you.

## Reporting a vulnerability

Email the operator listed on the site's Privacy page. Please give us a reasonable time to fix the issue before you
publish it.
