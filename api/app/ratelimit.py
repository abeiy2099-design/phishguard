"""Fixed-window counters and lockouts in Redis."""
from fastapi import HTTPException, Request
from redis.asyncio import Redis

from app.config import get_settings

LOGIN_IP_LIMIT, LOGIN_IP_WINDOW = 20, 300
ACCOUNT_FAIL_LIMIT, ACCOUNT_FAIL_WINDOW, ACCOUNT_LOCK_SECONDS = 5, 900, 900
REGISTER_IP_LIMIT, REGISTER_IP_WINDOW = 10, 3600
TOTP_USER_LIMIT, TOTP_USER_WINDOW = 10, 900

TOO_MANY = "Too many attempts. Wait a few minutes and try again."


def client_ip(request: Request) -> str:
    # the N-th entry from the right is the one our own trusted proxy added; with 0 the header is ignored
    hops = get_settings().trusted_proxy_hops
    parts = [p.strip() for p in request.headers.get("x-forwarded-for", "").split(",") if p.strip()]
    if hops and len(parts) >= hops:
        return parts[-hops]
    return request.client.host if request.client else "unknown"


async def hit(redis: Redis, key: str, limit: int, window: int) -> None:
    """Count one attempt; raise 429 once the window's limit is exceeded."""
    count = await redis.incr(key)
    if count == 1:
        await redis.expire(key, window)
    if count > limit:
        raise HTTPException(429, TOO_MANY)


async def ensure_not_locked(redis: Redis, email: str) -> None:
    if await redis.exists(f"lock:login:{email}"):
        raise HTTPException(429, TOO_MANY)


async def record_failure(redis: Redis, email: str) -> None:
    key = f"fail:login:{email}"
    fails = await redis.incr(key)
    if fails == 1:
        await redis.expire(key, ACCOUNT_FAIL_WINDOW)
    if fails >= ACCOUNT_FAIL_LIMIT:
        await redis.set(f"lock:login:{email}", 1, ex=ACCOUNT_LOCK_SECONDS)
        await redis.delete(key)


async def clear_failures(redis: Redis, email: str) -> None:
    await redis.delete(f"fail:login:{email}")
