import asyncio
import uuid

from alembic import command
from alembic.config import Config

from app.db import SessionLocal
from app.models import Analysis
from app.worker import ping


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


def test_debug_ping_creates_queued_analysis(client):
    r = client.post("/api/debug/ping")
    assert r.status_code == 202
    r = client.get(f"/api/debug/ping/{r.json()['id']}")
    assert r.status_code == 200
    assert r.json()["status"] == "queued"


def test_debug_ping_unknown_id_is_404(client):
    assert client.get(f"/api/debug/ping/{uuid.uuid4()}").status_code == 404


def test_worker_ping_marks_analysis_done():
    async def run() -> Analysis:
        async with SessionLocal() as db:
            analysis = Analysis(source="ping")
            db.add(analysis)
            await db.commit()
        await ping({"job_id": "test-job"}, str(analysis.id))
        async with SessionLocal() as db:
            return await db.get(Analysis, analysis.id)

    done = asyncio.run(run())
    assert done.status == "done"
    assert done.result == {"pong": True, "job_id": "test-job"}
    assert done.finished_at is not None


def test_worker_ping_ignores_missing_analysis():
    asyncio.run(ping({"job_id": "x"}, str(uuid.uuid4())))  # must not raise


def test_migrations_downgrade_and_upgrade_cleanly():
    cfg = Config("alembic.ini")
    command.downgrade(cfg, "base")
    command.upgrade(cfg, "head")
