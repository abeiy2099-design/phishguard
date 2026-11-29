from arq import create_pool
from arq.connections import ArqRedis, RedisSettings

from app.config import get_settings

redis_settings = RedisSettings.from_dsn(get_settings().redis_url)


async def open_pool() -> ArqRedis:
    return await create_pool(redis_settings)
