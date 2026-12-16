"""Application configuration powered by Pydantic v2 settings."""

import ipaddress
from functools import lru_cache
from typing import Literal
from urllib.parse import urlparse

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy.engine import make_url

_DEV_DEFAULT_JWT_SECRET = "aegisgraph-local-dev-only-jwt-secret-change-in-prod-32bytes"
_DEV_DEFAULT_DB_PASSWORD = "change_me_local_dev_only"
_DISALLOWED_PROD_HOSTS = frozenset({"localhost", "127.0.0.1", "::1", "0.0.0.0"})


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
    api_docs_enabled: bool | None = None
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"

    cors_origins: list[str] = Field(
        default_factory=lambda: ["http://localhost:5173", "http://127.0.0.1:5173"]
    )
    trusted_hosts: list[str] = Field(
        default_factory=lambda: ["localhost", "127.0.0.1", "testserver", "backend"]
    )
    trusted_proxy_ips: list[str] = Field(default_factory=list)
    auth_rate_limit_per_minute: int = Field(default=60, ge=1, le=1000)
    mutation_rate_limit_per_minute: int = Field(default=60, ge=1, le=1000)

    database_url: str = Field(
        default="postgresql+psycopg://aegisgraph:change_me_local_dev_only@localhost:5434/aegisgraph"
    )
    db_pool_size: int = Field(default=10, ge=2, le=100)
    db_max_overflow: int = Field(default=10, ge=0, le=100)
    db_pool_recycle_seconds: int = Field(default=1800, ge=60, le=7200)
    db_pool_timeout_seconds: int = Field(default=15, ge=2, le=60)
    db_statement_timeout_ms: int = Field(default=30000, ge=1000, le=300000)
    worker_db_statement_timeout_ms: int = Field(default=120000, ge=5000, le=600000)
    redis_url: str = Field(default="redis://localhost:6379/0")
    celery_broker_connection_timeout_seconds: int = Field(default=3, ge=1, le=30)
    celery_worker_max_tasks_per_child: int = Field(default=100, ge=10, le=1000)

    jwt_secret_key: str = Field(default=_DEV_DEFAULT_JWT_SECRET, min_length=32)
    jwt_algorithm: Literal["HS256"] = "HS256"
    access_token_expire_minutes: int = Field(default=15, ge=1, le=120)
    refresh_token_expire_days: int = Field(default=7, ge=1, le=90)
    refresh_cookie_name: str = Field(default="aegisgraph_refresh_token", min_length=3)
    cookie_secure: bool = False
    cookie_samesite: Literal["lax", "strict", "none"] = "lax"

    # Security ingestion & scanner worker settings (Phase 3)
    ingestion_storage_dir: str = Field(default="/var/lib/aegisgraph/ingestion")
    max_ingestion_upload_bytes: int = Field(default=25 * 1024 * 1024, ge=1024, le=100 * 1024 * 1024)
    max_archive_uncompressed_bytes: int = Field(
        default=100 * 1024 * 1024, ge=1024, le=500 * 1024 * 1024
    )
    max_archive_files: int = Field(default=2000, ge=1, le=10000)
    scanner_timeout_seconds: int = Field(default=180, ge=10, le=900)
    git_clone_timeout_seconds: int = Field(default=60, ge=5, le=300)
    allowed_repo_hosts: list[str] = Field(default_factory=list)

    # Vulnerability & Threat Intelligence settings (Phase 4)
    nvd_api_key: str | None = Field(default=None, repr=False)
    nvd_api_base_url: str = Field(default="https://services.nvd.nist.gov/rest/json/cves/2.0")
    cisa_kev_feed_url: str = Field(
        default="https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    )
    first_epss_api_base_url: str = Field(default="https://api.first.org/data/v1/epss")
    mitre_attack_stix_url: str = Field(
        default="https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"
    )
    intel_http_timeout_seconds: int = Field(default=20, ge=2, le=120)
    intel_cache_ttl_seconds: int = Field(default=86400, ge=60, le=604800)
    nvd_rate_limit_delay_seconds: float = Field(default=0.7, ge=0.0, le=30.0)
    intel_sync_max_cves_per_run: int = Field(default=50, ge=1, le=500)

    # Strictly development-only demo bootstrap & auto-login
    demo_seed_enabled: bool = False
    dev_auto_login_enabled: bool = False
    demo_user_email: str = Field(default="demo@aegisgraph.example", min_length=5)
    demo_user_password: str | None = Field(default=None, repr=False)
    demo_user_full_name: str = Field(default="Demo Security Lead", min_length=2)
    demo_workspace_name: str = Field(default="AegisGraph Demo Environment", min_length=2)

    # Phase 7 ML/DL Threat Detection settings (CPU-only execution)
    ml_storage_dir: str = Field(default="/var/lib/aegisgraph/ingestion/ml_models")
    ml_min_unsupervised_samples: int = Field(default=10, ge=5, le=1000)
    ml_min_supervised_samples: int = Field(default=24, ge=10, le=5000)
    ml_default_contamination: float = Field(default=0.12, ge=0.01, le=0.49)

    # Phase 8 Threat Intelligence Correlation, RAG & AI Security Analyst settings
    llm_provider: str = Field(default="openrouter")
    openrouter_api_key: str | None = Field(default=None, repr=False)
    openrouter_base_url: str = Field(default="https://openrouter.ai/api/v1")
    llm_api_key: str | None = Field(default=None, repr=False)
    llm_base_url: str | None = Field(default=None)
    gemini_api_key: str | None = Field(default=None, repr=False)
    gemini_base_url: str = Field(default="https://generativelanguage.googleapis.com")
    ollama_base_url: str = Field(default="http://ollama:11434")
    llm_model: str = Field(default="openai/gpt-4o-mini")
    llm_timeout_seconds: int = Field(default=30, ge=5, le=120)
    llm_max_tokens: int = Field(default=1200, ge=128, le=4096)
    llm_temperature: float = Field(default=0.1, ge=0.0, le=1.0)
    rag_embedding_model: str = Field(default="sentence-transformers/all-MiniLM-L6-v2")
    rag_top_k: int = Field(default=8, ge=1, le=20)
    rag_min_relevance: float = Field(default=0.22, ge=0.0, le=0.95)
    analyst_rate_limit_per_minute: int = Field(default=20, ge=1, le=200)

    # Phase 9 Security Simulations, Evidence & Reporting
    evidence_storage_dir: str = Field(default="/var/lib/aegisgraph/ingestion/evidence")
    reports_storage_dir: str = Field(default="/var/lib/aegisgraph/ingestion/reports")
    max_evidence_upload_bytes: int = Field(default=10 * 1024 * 1024, ge=1024, le=50 * 1024 * 1024)
    simulation_max_hops: int = Field(default=6, ge=1, le=6)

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

    @property
    def should_enable_api_docs(self) -> bool:
        """Disable API docs by default in staging/production unless explicitly enabled."""
        if self.api_docs_enabled is not None:
            return self.api_docs_enabled
        return self.app_env in ("development", "test")

    @model_validator(mode="after")
    def validate_production_secrets(self) -> "Settings":
        """Enforce hardened secret, network, cookie, and allowlist settings outside dev/test."""
        if self.cookie_samesite == "none" and not self.cookie_secure:
            raise ValueError("COOKIE_SECURE must be true when COOKIE_SAMESITE='none'")

        if self.app_env in ("staging", "production"):
            trimmed_jwt = self.jwt_secret_key.strip()
            if (
                trimmed_jwt == _DEV_DEFAULT_JWT_SECRET
                or len(trimmed_jwt) < 32
                or len(set(trimmed_jwt)) < 10
            ):
                raise ValueError("JWT_SECRET_KEY must be strong and explicitly set in staging/prod")
            if self.dev_auto_login_enabled or self.demo_seed_enabled:
                raise ValueError(
                    "DEV_AUTO_LOGIN_ENABLED and DEMO_SEED_ENABLED must be false in "
                    "staging/production"
                )
            if not self.cookie_secure:
                raise ValueError("COOKIE_SECURE must be true in staging/production")
            if self.access_token_expire_minutes > 60:
                raise ValueError(
                    "ACCESS_TOKEN_EXPIRE_MINUTES must not exceed 60 in staging/production"
                )

            parsed_db = make_url(self.database_url)
            if not parsed_db.password or parsed_db.password == _DEV_DEFAULT_DB_PASSWORD:
                raise ValueError(
                    "DATABASE_URL must use non-default credentials in staging/production"
                )

            cleaned_cors = [origin.strip() for origin in self.cors_origins if origin.strip()]
            if not cleaned_cors:
                raise ValueError("CORS_ORIGINS must define explicit origins in staging/production")
            for origin in cleaned_cors:
                if "*" in origin:
                    raise ValueError("Wildcard CORS origins are forbidden in staging/production")
                parsed_origin = urlparse(origin)
                origin_host = (parsed_origin.hostname or "").lower()
                if parsed_origin.scheme not in ("http", "https") or not origin_host:
                    raise ValueError(f"Invalid CORS origin '{origin}' in staging/production")
                if self.app_env == "production" and parsed_origin.scheme != "https":
                    raise ValueError("Production CORS_ORIGINS must use https:// scheme")
                if origin_host in _DISALLOWED_PROD_HOSTS or origin_host.endswith(".localhost"):
                    raise ValueError(
                        "Localhost/loopback CORS origins are forbidden in staging/production"
                    )

            cleaned_repo_hosts = [h.strip().lower() for h in self.allowed_repo_hosts if h.strip()]
            if not cleaned_repo_hosts:
                raise ValueError(
                    "ALLOWED_REPO_HOSTS must be configured and non-empty in staging/production"
                )
            for host in cleaned_repo_hosts:
                if "*" in host or host in _DISALLOWED_PROD_HOSTS or host.endswith(
                    (".local", ".internal", ".localhost")
                ):
                    raise ValueError(f"Invalid repository allowlist host '{host}'")
                try:
                    ip_obj = ipaddress.ip_address(host)
                    if (
                        ip_obj.is_private
                        or ip_obj.is_loopback
                        or ip_obj.is_link_local
                        or not ip_obj.is_global
                    ):
                        raise ValueError(f"Non-public repository allowlist IP '{host}'")
                except ValueError as exc:
                    if "Non-public" in str(exc):
                        raise

            cleaned_trusted_hosts = [h.strip() for h in self.trusted_hosts if h.strip()]
            if not cleaned_trusted_hosts or "*" in cleaned_trusted_hosts:
                raise ValueError(
                    "TRUSTED_HOSTS must be explicitly configured without wildcards in "
                    "staging/production"
                )
        return self


@lru_cache
def get_settings() -> Settings:
    """Return cached application settings instance."""
    return Settings()
