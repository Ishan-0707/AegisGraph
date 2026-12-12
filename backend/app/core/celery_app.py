"""Celery application configuration for asynchronous ingestion and scanning."""

from celery import Celery
from celery.signals import worker_ready

from app.core.config import get_settings

settings = get_settings()

celery_app = Celery(
    "aegisgraph",
    broker=settings.redis_url,
    backend=settings.redis_url,
    include=[
        "app.modules.ingestion.tasks",
        "app.modules.vuln_intel.tasks",
        "app.modules.graph.tasks",
        "app.modules.attack_paths.tasks",
        "app.modules.ml_detection.tasks",
        "app.modules.ai_analyst.tasks",
        "app.modules.simulations.tasks",
        "app.modules.reports.tasks",
    ],
)

celery_app.conf.update(
    task_serializer="json",
    result_serializer="json",
    accept_content=["json"],
    timezone="UTC",
    enable_utc=True,
    task_track_started=True,
    task_acks_late=True,
    worker_prefetch_multiplier=1,
    task_soft_time_limit=settings.scanner_timeout_seconds * 3 + 30,
    task_time_limit=settings.scanner_timeout_seconds * 3 + 60,
    result_expires=3600,
)


@worker_ready.connect
def on_worker_ready(**_kwargs) -> None:
    """Publish live scanner binary availability and versions to Redis when worker starts."""
    from app.modules.ingestion.scanners import publish_scanner_capabilities

    publish_scanner_capabilities(settings)
