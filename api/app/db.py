from collections.abc import AsyncIterator

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from app.config import get_settings

# psycopg 3 serves both the async app and Alembic's sync migrations with one URL
_settings = get_settings()
# tests run each case on its own event loop, so pooled connections can't be reused there
engine = (
    create_async_engine(_settings.database_url, poolclass=NullPool)
    if _settings.env == "test"
    else create_async_engine(_settings.database_url, pool_pre_ping=True)
)
SessionLocal = async_sessionmaker(engine, expire_on_commit=False)


async def get_db() -> AsyncIterator[AsyncSession]:
    async with SessionLocal() as session:
        yield session
