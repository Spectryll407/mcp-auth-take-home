from functools import lru_cache

from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    public_url: str = "http://localhost:8000"

    oidc_issuer: str
    oidc_internal_base_url: str | None = None
    oidc_client_id: str
    oidc_client_secret: SecretStr
    oidc_scopes: str = "openid profile email offline_access hr.read hr.write"

    hr_api_url: str
    redis_url: str = "redis://localhost:6379/0"
    token_encryption_key: SecretStr

    idp_timeout_seconds: float = 15.0
    hr_api_timeout_seconds: float = 10.0
    refresh_margin_seconds: int = 60
    refresh_lock_seconds: float = 30.0
    refresh_wait_seconds: float = 20.0
    session_store_ttl_seconds: int = 7 * 24 * 3600
    mcp_token_ttl_seconds: int = 3600

    log_level: str = "INFO"

    @property
    def callback_url(self) -> str:
        return f"{self.public_url.rstrip('/')}/oauth/callback"


@lru_cache
def get_settings() -> Settings:
    return Settings()
