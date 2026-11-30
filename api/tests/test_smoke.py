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


def _routes(routes):
    from fastapi.routing import APIRoute

    for r in routes:
        if isinstance(r, APIRoute):
            yield r.path, r
        elif hasattr(r, "original_router"):  # FastAPI >= 0.16x wraps include_router(); paths already carry the prefix
            yield from _routes(r.original_router.routes)


def _dependency_names(dependant) -> set[str]:
    names = set()
    for d in dependant.dependencies:
        names.add(getattr(d.call, "__name__", ""))
        names |= _dependency_names(d)
    return names


def test_only_the_expected_routes_are_public():
    from app.main import app

    found = list(_routes(app.routes))
    assert len(found) >= 23, "route walk missed routers; this test would pass vacuously"
    public = {
        f"{','.join(sorted(r.methods))} {path}"
        for path, r in found
        if not _dependency_names(r.dependant) & {"current_user", "require_admin"}
    }
    # adding a public route is a security decision: update this list on purpose
    assert public == {
        "GET /healthz",
        "GET /api/auth/csrf",
        "GET /api/auth/setup",
        "POST /api/auth/login",
        "POST /api/auth/logout",
        "POST /api/auth/register",
        "GET /api/demo/analyses",
        "GET /api/demo/analyses/{sample_id}",
        "POST /api/check",
        "POST /api/check/sender",
    }
