"""Point the app at a throwaway database before anything imports it.

Runs inside the compose network: `docker compose run --rm api ...` (see README).
"""
import os
from urllib.parse import urlsplit, urlunsplit

import psycopg
import pytest
import redis

_url = urlsplit(os.environ["DATABASE_URL"])
TEST_DB = f"{_url.path.lstrip('/')}_test"
os.environ["DATABASE_URL"] = urlunsplit(_url._replace(path=f"/{TEST_DB}"))
os.environ["REDIS_URL"] = "redis://redis:6379/15"
os.environ["ENV"] = "test"
os.environ["DEMO_MODE"] = "true"
# tests must never reach the real API, even if the host environment has a key
os.environ["ANTHROPIC_API_KEY"] = ""

TEST_DB_CONNINFO = urlunsplit(_url._replace(scheme="postgresql", path=f"/{TEST_DB}"))
ADMIN_CONNINFO = urlunsplit(_url._replace(scheme="postgresql", path="/postgres"))


def sql(query: str, *params):
    """Run one statement against the test database; returns all rows for SELECTs."""
    with psycopg.connect(TEST_DB_CONNINFO, autocommit=True) as conn:
        cur = conn.execute(query, params)
        return cur.fetchall() if cur.description else None


@pytest.fixture(scope="session", autouse=True)
def test_database():
    with psycopg.connect(ADMIN_CONNINFO, autocommit=True) as conn:
        conn.execute(f'DROP DATABASE IF EXISTS "{TEST_DB}" WITH (FORCE)')
        conn.execute(f'CREATE DATABASE "{TEST_DB}"')

    from alembic import command
    from alembic.config import Config

    command.upgrade(Config("alembic.ini"), "head")
    yield
    with psycopg.connect(ADMIN_CONNINFO, autocommit=True) as conn:
        conn.execute(f'DROP DATABASE IF EXISTS "{TEST_DB}" WITH (FORCE)')


@pytest.fixture(autouse=True)
def no_blocklist_network(monkeypatch):
    """Tests that turn demo mode off must never query real DNS blocklists; default answer: unavailable."""
    from app.analysis import live

    async def unavailable(_name, _zone):
        return None

    monkeypatch.setattr(live, "dnsbl_query", unavailable)


@pytest.fixture(autouse=True)
def clean_state():
    sql("TRUNCATE users, invites, sessions, recovery_codes, analyses, gmail_accounts CASCADE")
    redis.Redis.from_url(os.environ["REDIS_URL"]).flushdb()


@pytest.fixture
def client():
    """TestClient that echoes the current CSRF cookie on every request, like the web app does."""
    from fastapi.testclient import TestClient

    from app.main import app

    with TestClient(app) as c:
        c.get("/api/auth/csrf")

        def add_csrf(request):
            request.headers["x-csrf-token"] = c.cookies.get("pg_csrf", "")

        c.event_hooks["request"] = [add_csrf]
        yield c
