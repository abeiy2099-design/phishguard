# Deploying on an Ubuntu server

This guide runs PhishGuard on one Ubuntu 24.04 server with Docker Compose and Caddy for HTTPS. It's a starting point
for a small team, not a high-availability setup.

You need:

- a server with at least 2 GB of RAM and 20 GB of disk;
- a domain name with an A (and AAAA, if you use IPv6) record pointing at the server;
- SSH access with a key.

## 1. Prepare the server

```bash
sudo apt update && sudo apt upgrade -y
sudo apt install -y unattended-upgrades git
sudo dpkg-reconfigure -plow unattended-upgrades

# firewall: SSH, HTTP (for certificate issuance and redirect) and HTTPS
sudo ufw allow OpenSSH
sudo ufw allow 80/tcp
sudo ufw allow 443
sudo ufw enable
```

Docker publishes container ports around `ufw`, so the production override publishes only Caddy's ports 80 and 443.
Don't add other `ports:` entries.

Install Docker Engine and the Compose plugin from Docker's own repository, following
<https://docs.docker.com/engine/install/ubuntu/>. Then add your user to the `docker` group and log in again.

## 2. Get the code and configure it

```bash
git clone <your PhishGuard repository> phishguard
cd phishguard
cp .env.example .env
```

Generate the secrets:

```bash
python3 -c "import secrets; print('POSTGRES_PASSWORD=' + secrets.token_urlsafe(32))"
python3 -c "import secrets; print('SECRET_KEY=' + secrets.token_urlsafe(48))"
```

Edit `.env`:

| Setting | Value |
|---------|-------|
| `POSTGRES_PASSWORD` | the generated value |
| `SECRET_KEY` | the generated value; keep a copy somewhere safe, because losing it makes stored two-factor secrets and Gmail tokens unreadable |
| `DOMAIN` | your domain, for example `phishguard.example.com` (add this line) |
| `PUBLIC_BASE_URL` | `https://` + your domain |
| `DEMO_MODE` | `false` to run real lookups and AI verdicts, `true` to keep everything on the server |
| `ANTHROPIC_API_KEY` | needed for AI verdicts when `DEMO_MODE=false` |

The production override sets `ENV=production` and `TRUSTED_PROXY_HOPS=1` for you. In production the API refuses to
start with the default `SECRET_KEY`, and cookies are marked `Secure`.

Before the first build, set the operator details shown in the footer and legal pages in `web/src/lib/operator.ts`,
and have `web/src/content/legal.ts` reviewed for your situation.

## 3. Start it

```bash
docker compose -f docker-compose.yml -f deploy/compose.prod.yml up -d --build
docker compose -f docker-compose.yml -f deploy/compose.prod.yml ps
```

Caddy gets a certificate on the first request to your domain. Check `https://<your domain>/api/health`.

**Create the admin account right away.** The first account registered on a fresh server becomes the admin. Open the
site, sign up, turn on two-factor sign-in in Settings, then invite your team from Settings.

To try it with the sample emails:

```bash
docker compose -f docker-compose.yml -f deploy/compose.prod.yml exec api python -m scripts.seed_demo you@example.com
```

### Server that already runs nginx

If ports 80 and 443 belong to an existing nginx, skip Caddy: use `deploy/compose.nginx.yml` instead of
`deploy/compose.prod.yml`, copy `deploy/nginx.conf.example` into `/etc/nginx/sites-available/`, set your domain, enable
it, then run `certbot --nginx -d <your domain>`. The web app listens on `127.0.0.1:3100` (`WEB_PORT` in `.env`). On a
small server, build the images elsewhere and load them (`docker save phishguard-api phishguard-web | ssh <server>
docker load`), because the Next.js build needs over 1 GB of memory.

## 4. Optional: Gmail import

Create a Google Cloud OAuth client of type "Web application", add `https://<your domain>/api/gmail/callback` as an
authorized redirect URI, put the client id and secret in `.env` (`GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`) and
restart. Until Google verifies your app for the restricted `gmail.readonly` scope, only test users listed on the OAuth
consent screen can connect.

## 5. Backups

Analyses expire after 90 days, but accounts don't. Back up the database every night and copy the dumps off the server:

```bash
# /etc/cron.d/phishguard-backup
15 2 * * * <your user> cd /home/<your user>/phishguard && docker compose exec -T db pg_dump -U phishguard -Fc phishguard > /var/backups/phishguard-$(date +\%F).dump && find /var/backups -name 'phishguard-*.dump' -mtime +14 -delete
```

Dumps contain submitted emails, so store them encrypted. Test a restore at least once:
`docker compose exec -T db pg_restore -U phishguard -d phishguard --clean < file.dump`.

## 6. Updates

```bash
git pull
docker compose -f docker-compose.yml -f deploy/compose.prod.yml up -d --build
```

Migrations run when the API starts. Read the release notes before upgrading, and take a backup first.

## 7. Checklist

- [ ] DNS points at the server and HTTPS works
- [ ] `.env` has generated `POSTGRES_PASSWORD` and `SECRET_KEY`, and a copy of `SECRET_KEY` is stored safely
- [ ] admin account created, with two-factor sign-in on
- [ ] only ports 22, 80 and 443 reachable from outside
- [ ] nightly backup running, restore tested
- [ ] operator details and legal pages updated for your organisation
