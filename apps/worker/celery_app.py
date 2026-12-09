"""Celery application configured for Redis broker & backend."""

from __future__ import annotations

from celery import Celery

from apps.api.config import get_settings

settings = get_settings()

celery_app = Celery(
    "shadeguard_worker",
    broker=settings.celery_broker_url,
    backend=settings.celery_result_backend,
    include=["apps.worker.tasks"],
)
celery_app.conf.update(
    task_serializer="json",
    result_serializer="json",
    accept_content=["json"],
    task_acks_late=True,
    worker_prefetch_multiplier=1,
    task_time_limit=300,
)
