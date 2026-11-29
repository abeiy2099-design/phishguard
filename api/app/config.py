from functools import lru_cache

from pydantic import model_validator
from pydantic_settings import BaseSettings

DEV_SECRET_KEY = "dev-insecure-secret-key-change-me"


class Settings(BaseSettings):
    env: str = "development"
    log_level: str = "INFO"
    demo_mode: bool = True
    retention_days: int = 90
    database_url: str
    redis_url: str
    anthropic_api_key: str = ""
    claude_model: str = "claude-sonnet-5-5"
    claude_effort: str = "medium"
    claude_timeout: float = 90.0
    # Claude calls per user per UTC day; cached and demo verdicts don't count
    claude_daily_limit: int = 50
    # Claude calls per UTC day for the public check page, shared by all visitors
    public_ai_daily_limit: int = 30
    # optional reputation feed (https://auth.abuse.ch/); ignored in demo mode
    urlhaus_auth_key: str = ""
    # encrypts TOTP secrets at rest; must be set to a long random value outside development
    secret_key: str = DEV_SECRET_KEY
    session_hours: int = 12
    # where people reach the web app; used for the Google OAuth redirect URI
    public_base_url: str = "http://127.0.0.1:3000"
    # Gmail import is off unless both are set (Google Cloud OAuth client, web application type)
    google_client_id: str = ""
    google_client_secret: str = ""
    # Reverse proxies in front of the web app that overwrite/append X-Forwarded-For (e.g. Caddy = 1).
    # Next.js passes the header through untouched, so 0 (ignore it) is the only safe value without one.
    trusted_proxy_hops: int = 0

    @model_validator(mode="after")
    def _require_real_secret(self) -> "Settings":
        if not self.is_dev and (self.secret_key == DEV_SECRET_KEY or len(self.secret_key) < 32):
            raise ValueError("SECRET_KEY must be set to a random value of at least 32 characters")
        return self

    @property
    def is_dev(self) -> bool:
        return self.env in ("development", "test")

    @property
    def cookie_secure(self) -> bool:
        return not self.is_dev


@lru_cache
def get_settings() -> Settings:
    return Settings()
