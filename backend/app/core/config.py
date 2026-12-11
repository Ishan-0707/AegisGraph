"""Application configuration powered by Pydantic v2 settings."""

from functools import lru_cache
from typing import Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Environment-driven configuration for AegisGraph backend."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    app_name: str = Field(default="AegisGraph", min_length=1)
    app_env: Literal["development", "staging", "production", "test"] = "development"
    app_version: str = Field(default="0.1.0", min_length=1)
    api_v1_prefix: str = Field(default="/api/v1")
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"

    cors_origins: list[str] = Field(
        default_factory=lambda: ["http://localhost:5173", "http://127.0.0.1:5173"]
    )

    database_url: str = Field(
        default="postgresql+psycopg://aegisgraph:change_me_local_dev_only@localhost:5434/aegisgraph"
    )
    redis_url: str = Field(default="redis://localhost:6379/0")

    @field_validator("api_v1_prefix")
    @classmethod
    def validate_api_prefix(cls, value: str) -> str:
        """Ensure API prefix begins with a slash and has no trailing slash."""
        cleaned = value.strip()
        if not cleaned.startswith("/"):
            raise ValueError("api_v1_prefix must start with '/'")
        return cleaned.rstrip("/") or "/api/v1"

    @field_validator("database_url")
    @classmethod
    def validate_database_url(cls, value: str) -> str:
        """Require a PostgreSQL connection string."""
        cleaned = value.strip()
        if not (
            cleaned.startswith("postgresql+psycopg://")
            or cleaned.startswith("postgresql://")
        ):
            raise ValueError(
                "database_url must use postgresql+psycopg:// or postgresql:// scheme"
            )
        return cleaned

    @field_validator("redis_url")
    @classmethod
    def validate_redis_url(cls, value: str) -> str:
        """Require a Redis connection string."""
        cleaned = value.strip()
        if not (cleaned.startswith("redis://") or cleaned.startswith("rediss://")):
            raise ValueError("redis_url must use redis:// or rediss:// scheme")
        return cleaned


@lru_cache
def get_settings() -> Settings:
    """Return cached application settings instance."""
    return Settings()
