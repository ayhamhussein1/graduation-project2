"""Linux worker entry: celery -A toolkit.worker:celery worker --concurrency=1."""

import os
import platform

from toolkit import create_app

if platform.system() != "Linux":
    raise RuntimeError("Real Celery execution requires the target Linux environment.")
if os.geteuid() == 0:
    raise RuntimeError("Run the worker as an unprivileged user.")

app = create_app()
celery = app.extensions["celery"]
