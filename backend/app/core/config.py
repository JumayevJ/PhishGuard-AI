from functools import lru_cache
from pathlib import Path

from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")
    environment: str = "development"
    database_url: str = "sqlite:///./phishguard.db"
    redis_url: str = ""
    secret_key: str
    public_origin: str = "http://localhost:8080"
    cookie_secure: bool = False
    access_minutes: int = 10
    refresh_days: int = 7
    retention_days: int = 90
    docs_enabled: bool = True
    model_dir: Path = Path("../ml/artifacts")
    reputation_path: Path = Path("../ml/artifacts/reputation.json")
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_password: str = ""
    smtp_from: str = ""
    max_body_bytes: int = 1_100_000

    @model_validator(mode="after")
    def validate_security(self):
        if len(self.secret_key) < 32:
            raise ValueError("SECRET_KEY must have at least 32 characters")
        if self.environment == "production":
            if not self.cookie_secure or not self.public_origin.startswith("https://"):
                raise ValueError("Production requires HTTPS and secure cookies")
            if not self.redis_url or not self.database_url.startswith("postgresql"):
                raise ValueError("Production requires PostgreSQL and Redis")
        return self


@lru_cache
def settings() -> Settings:
    return Settings()  # type: ignore[call-arg]
