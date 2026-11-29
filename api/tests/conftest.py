"""Point the app at a throwaway database before anything imports it.

Runs inside the compose network: `docker compose run --rm api ...` (see README).
"""
import os
from urllib.parse import urlsplit, urlunsplit

import psycopg
import pytest

_url = urlsplit(os.environ["DATABASE_URL"])
TEST_DB = f"{_url.path.lstrip('/')}_test"
os.environ["DATABASE_URL"] = urlunsplit(_url._replace(path=f"/{TEST_DB}"))
os.environ["REDIS_URL"] = "redis://redis:6379/15"
os.environ["ENV"] = "test"
os.environ["DEMO_MODE"] = "true"


def _admin_conninfo() -> str:
    # same server and credentials, maintenance database, plain libpq URL
    return urlunsplit(_url._replace(scheme="postgresql", path="/postgres"))


@pytest.fixture(scope="session", autouse=True)
def test_database():
    with psycopg.connect(_admin_conninfo(), autocommit=True) as conn:
        conn.execute(f'DROP DATABASE IF EXISTS "{TEST_DB}" WITH (FORCE)')
        conn.execute(f'CREATE DATABASE "{TEST_DB}"')

    from alembic import command
    from alembic.config import Config

    command.upgrade(Config("alembic.ini"), "head")
    yield
    with psycopg.connect(_admin_conninfo(), autocommit=True) as conn:
        conn.execute(f'DROP DATABASE IF EXISTS "{TEST_DB}" WITH (FORCE)')
