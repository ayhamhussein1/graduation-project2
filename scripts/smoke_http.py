"""Actual loopback HTTP smoke test using a temporary, empty, labelled test instance.

No security tools, targets, credentials or findings are created. The server is
started as a child and terminated after verification. This is not a lab scan.
"""

import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import ProxyHandler, build_opener

from flask_migrate import upgrade

from toolkit import create_app
from toolkit.config import initialize_config


def main():
    with tempfile.TemporaryDirectory(prefix="toolkit_http_test_") as temporary:
        directory = Path(temporary)
        initialize_config(directory)
        app = create_app({"INSTANCE_PATH": temporary})
        with app.app_context():
            upgrade()
            from toolkit.extensions import db

            db.engine.dispose()
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
        environment = dict(os.environ, TOOLKIT_INSTANCE_PATH=temporary)
        process = subprocess.Popen(
            [sys.executable, "-m", "toolkit", "serve", "--port", str(port)],
            env=environment,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            shell=False,
        )
        try:
            opener = build_opener(ProxyHandler({}))
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                try:
                    with opener.open(f"http://127.0.0.1:{port}/login", timeout=1) as response:
                        body = response.read().decode()
                        assert response.status == 200
                        assert "csrf_token" in body
                        assert response.headers["X-Content-Type-Options"] == "nosniff"
                        assert "Content-Security-Policy" in response.headers
                    print("PASSED: Waitress served loopback login with CSRF (empty test DB).")
                    return
                except HTTPError as exc:
                    raise RuntimeError(f"Loopback login returned HTTP {exc.code}") from exc
                except URLError:
                    if process.poll() is not None:
                        raise RuntimeError(
                            "Waitress exited before accepting loopback requests"
                        ) from None
                    time.sleep(0.1)
            raise RuntimeError("Local HTTP startup deadline exceeded")
        finally:
            process.terminate()
            process.wait(timeout=5)


if __name__ == "__main__":
    main()
