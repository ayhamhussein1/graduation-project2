"""Read-only discovery: no network probing, installation or automatic tool execution."""

import importlib.metadata
import platform
import shutil


def diagnose():
    packages = {}
    for name in ("Flask", "SQLAlchemy", "alembic", "celery", "redis", "reportlab"):
        try:
            packages[name] = importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError:
            packages[name] = "Not installed"
    return {
        "python": platform.python_version(),
        "platform": platform.system(),
        "packages": packages,
        "tools": {
            name: {
                "available": shutil.which(name) is not None,
                "version": "Not verified (no executable invoked)",
            }
            for name in ("nmap", "nikto", "sqlmap", "hydra", "redis-server")
        },
    }
