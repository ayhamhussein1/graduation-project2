"""Celery/Redis wiring; SQLite remains the only durable result/state backend."""

from urllib.parse import urlsplit

from celery import Celery, Task
from celery.signals import worker_ready
from flask import current_app


def init_celery(app):
    broker = urlsplit(app.config["BROKER_URL"])
    if (
        broker.scheme != "redis"
        or broker.hostname not in {"127.0.0.1", "localhost", "::1"}
        or broker.username
        or broker.password
    ):
        raise ValueError("The broker must be an unauthenticated local Redis instance on loopback.")

    class ApplicationTask(Task):
        def __call__(self, *args, **kwargs):
            with app.app_context():
                return self.run(*args, **kwargs)

    celery = Celery(app.name, task_cls=ApplicationTask)
    celery.conf.update(
        task_default_queue=app.config.get("TASK_QUEUE", "toolkit"),
        broker_url=app.config["BROKER_URL"],
        task_ignore_result=True,
        task_serializer="json",
        accept_content=["json"],
        result_serializer="json",
        broker_connection_timeout=1,
        broker_connection_retry_on_startup=False,
        broker_transport_options={
            "socket_connect_timeout": 1,
            "socket_timeout": 1,
            "visibility_timeout": 600,
            "retry_on_timeout": False,
            "max_retries": 0,
        },
        task_publish_retry=False,
        task_acks_late=True,
        task_reject_on_worker_lost=True,
        worker_prefetch_multiplier=1,
        worker_concurrency=1,
    )

    @celery.task(name="toolkit.execute")
    def execute(scan_id, task_id):
        from toolkit.jobs import execute_scan

        return execute_scan(scan_id, task_id)

    @worker_ready.connect(weak=False)
    def recover_after_restart(sender=None, **kwargs):
        if sender is None or sender.app is not celery:
            return
        from toolkit.jobs import recover_interrupted

        with app.app_context():
            recover_interrupted()

    app.extensions["celery"] = celery
    return celery


def publish_scan(scan_id, task_id):
    current_app.extensions["celery"].send_task(
        "toolkit.execute", args=[scan_id, task_id], task_id=task_id, retry=False, expires=120
    )
