import logging
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, Request
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.account import router as account_router
from app.analyses import router as analyses_router
from app.auth import admin_router, router as auth_router
from app.config import get_settings
from app.db import get_db
from app.gmail import router as gmail_router
from app.logs import setup_logging
from app.middleware import csrf_and_headers
from app.public import router as public_router
from app.queue import open_pool

settings = get_settings()
setup_logging(settings.log_level)
log = logging.getLogger("phishguard.api")


@asynccontextmanager
async def lifespan(app: FastAPI):
    app.state.queue = await open_pool()
    yield
    await app.state.queue.aclose()


app = FastAPI(
    title="PhishGuard API",
    lifespan=lifespan,
    docs_url="/docs" if settings.is_dev else None,
    redoc_url=None,
    openapi_url="/openapi.json" if settings.is_dev else None,
)


app.middleware("http")(csrf_and_headers)
app.include_router(auth_router)
app.include_router(admin_router)
app.include_router(analyses_router)
app.include_router(account_router)
app.include_router(gmail_router)
app.include_router(public_router)


@app.exception_handler(Exception)
async def unhandled(request: Request, exc: Exception) -> JSONResponse:
    log.exception("unhandled error on %s %s", request.method, request.url.path)
    return JSONResponse({"detail": "Internal server error"}, status_code=500)


@app.get("/healthz")
async def healthz(request: Request, db: AsyncSession = Depends(get_db)) -> JSONResponse:
    checks = {}
    try:
        await db.execute(text("SELECT 1"))
        checks["db"] = "ok"
    except Exception:
        log.exception("healthz: db check failed")
        checks["db"] = "error"
    try:
        await request.app.state.queue.ping()
        checks["redis"] = "ok"
    except Exception:
        log.exception("healthz: redis check failed")
        checks["redis"] = "error"
    ok = all(v == "ok" for v in checks.values())
    return JSONResponse({"status": "ok" if ok else "degraded", **checks}, status_code=200 if ok else 503)
