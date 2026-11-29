import hmac

from fastapi import Request
from fastapi.responses import JSONResponse

from app.auth import CSRF_COOKIE

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
# a 5 MB email as JSON, plus escaping headroom
MAX_BODY_BYTES = 12 * 1024 * 1024


async def csrf_and_headers(request: Request, call_next):
    length = request.headers.get("content-length")
    if length and (not length.isdigit() or int(length) > MAX_BODY_BYTES):
        return JSONResponse({"detail": "Request too large"}, status_code=413)
    # double-submit: unsafe requests must echo the pg_csrf cookie in X-CSRF-Token
    if request.method not in SAFE_METHODS:
        cookie = request.cookies.get(CSRF_COOKIE, "")
        header = request.headers.get("x-csrf-token", "")
        if not cookie or not hmac.compare_digest(cookie, header):
            return JSONResponse({"detail": "CSRF token missing or invalid. Reload the page and try again."}, status_code=403)

    response = await call_next(request)
    h = response.headers
    h.setdefault("X-Content-Type-Options", "nosniff")
    h.setdefault("Referrer-Policy", "no-referrer")
    h.setdefault("X-Frame-Options", "DENY")
    h.setdefault("Cross-Origin-Opener-Policy", "same-origin")
    if request.url.path.startswith("/api/") or request.url.path == "/healthz":
        h.setdefault("Cache-Control", "no-store")
        h.setdefault("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
    return response
