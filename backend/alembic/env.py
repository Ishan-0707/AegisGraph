"""Alembic migration environment configuration."""

import os
from logging.config import fileConfig

from alembic import context
from sqlalchemy import engine_from_config, pool

from app.core.config import get_settings
from app.core.database import Base
from app.modules.ai_analyst import models as ai_analyst_models  # noqa: F401
from app.modules.assets import models as asset_models  # noqa: F401
from app.modules.attack_paths import models as attack_path_models  # noqa: F401
from app.modules.audit import models as audit_models  # noqa: F401
from app.modules.auth import models as auth_models  # noqa: F401
from app.modules.evidence import models as evidence_models  # noqa: F401
from app.modules.graph import models as graph_models  # noqa: F401
from app.modules.ingestion import models as ingestion_models  # noqa: F401
from app.modules.investigations import models as investigations_models  # noqa: F401
from app.modules.ml_detection import models as ml_detection_models  # noqa: F401
from app.modules.reports import models as reports_models  # noqa: F401
from app.modules.simulations import models as simulations_models  # noqa: F401
from app.modules.system import models as system_models  # noqa: F401
from app.modules.vuln_intel import models as vuln_intel_models  # noqa: F401
from app.modules.workspaces import models as workspace_models  # noqa: F401

config = context.config

if config.config_file_name is not None:
    fileConfig(config.config_file_name)

target_metadata = Base.metadata


def get_database_url() -> str:
    """Resolve database URL from Alembic x-arg, env, ini/config option, or settings."""
    x_args = context.get_x_argument(as_dictionary=True)
    if "db_url" in x_args:
        return x_args["db_url"]
    if env_url := os.getenv("DATABASE_URL"):
        return env_url
    if ini_url := config.get_main_option("sqlalchemy.url"):
        return ini_url
    return get_settings().database_url


def run_migrations_offline() -> None:
    """Run migrations in 'offline' mode."""
    url = get_database_url()
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        compare_type=True,
    )

    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    """Run migrations in 'online' mode."""
    configuration = config.get_section(config.config_ini_section, {})
    configuration["sqlalchemy.url"] = get_database_url()

    connectable = engine_from_config(
        configuration,
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )

    with connectable.connect() as connection:
        context.configure(
            connection=connection,
            target_metadata=target_metadata,
            compare_type=True,
        )

        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
