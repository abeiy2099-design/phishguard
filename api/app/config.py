from functools import lru_cache

from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    env: str = "development"
    log_level: str = "INFO"
    demo_mode: bool = True
    retention_days: int = 90
    database_url: str
    redis_url: str
    anthropic_api_key: str = ""

    @property
    def is_dev(self) -> bool:
        return self.env in ("development", "test")


@lru_cache
def get_settings() -> Settings:
    return Settings()
