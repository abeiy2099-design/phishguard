import asyncio
import uuid

from alembic import command
from alembic.config import Config

from app.worker import analyze


def test_healthz_reports_db_and_redis(client):
    r = client.get("/healthz")
    assert r.status_code == 200
    assert r.json() == {"status": "ok", "db": "ok", "redis": "ok"}


def test_security_headers_on_api_responses(client):
    h = client.get("/healthz").headers
    assert h["x-content-type-options"] == "nosniff"
    assert h["x-frame-options"] == "DENY"
    assert h["referrer-policy"] == "no-referrer"
    assert h["cache-control"] == "no-store"
    assert "frame-ancestors 'none'" in h["content-security-policy"]


def test_debug_routes_are_gone(client):
    assert client.post("/api/debug/ping").status_code == 404


def test_worker_ignores_missing_analysis():
    asyncio.run(analyze({"job_id": "x"}, str(uuid.uuid4())))  # must not raise


def test_migrations_downgrade_and_upgrade_cleanly():
    cfg = Config("alembic.ini")
    command.downgrade(cfg, "base")
    command.upgrade(cfg, "head")
