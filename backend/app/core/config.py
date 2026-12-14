"""Application configuration powered by Pydantic v2 settings."""

from functools import lru_cache
from typing import Literal

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_DEV_DEFAULT_JWT_SECRET = "aegisgraph-local-dev-only-jwt-secret-change-in-prod-32bytes"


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

    @model_validator(mode="after")
    def validate_production_secrets(self) -> "Settings":
        """Disallow default JWT secret and dev-only auth outside dev/test environments."""
        if self.app_env in ("staging", "production"):
            if self.jwt_secret_key == _DEV_DEFAULT_JWT_SECRET:
                raise ValueError("JWT_SECRET_KEY must be explicitly set in staging/production")
            if self.dev_auto_login_enabled or self.demo_seed_enabled:
                raise ValueError(
                    "DEV_AUTO_LOGIN_ENABLED and DEMO_SEED_ENABLED must be false in "
                    "staging/production"
                )
        return self


@lru_cache
def get_settings() -> Settings:
    """Return cached application settings instance."""
    return Settings()
