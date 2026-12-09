"""Opt-in Linux/Redis test of actual Celery delivery, using only a harmless child.

Temporary synthetic records never enter the user's database. This cannot validate
Nmap or other scanners. No Redis keys/queues belonging to other apps are flushed.
"""

import argparse
import json
import os
import platform
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

import psutil
import redis
from flask_migrate import upgrade

from toolkit import create_app
from toolkit.config import initialize_config
from toolkit.contracts import CommandSpec, Conclusion, ParsedResult, Profile
from toolkit.extensions import db
from toolkit.jobs import enqueue_scan
from toolkit.models import Account, Assessment, Scan, Target

SYNTHETIC_SERVICE = {"kind": "network", "address": "127.0.0.1", "ports": "1"}


class HarmlessAdapter:
    """Only for this opt-in harness; the target is a schema fixture, never contacted."""

    name = "runner-self-test"
    version = "SYNTHETIC_TEST_ONLY"
    parser_version = "selftest-1"
    profile = Profile("runner-self-test", name, "network", 10, max_output_bytes=4096)

    def build_command(self, target, profile, work_dir):
        code = (
            "import time; print('HARMLESS_BEGIN', flush=True); "
            "time.sleep(0.5); print('HARMLESS_END', flush=True)"
        )
        return CommandSpec(Path(sys.executable).resolve(), ("-u", "-c", code), 10, 4096)

    def parse(self, output, *, source_id, tool_version):
        if b"HARMLESS_END" not in output:
            raise ValueError("Harmless test output is incomplete.")
        return ParsedResult(
            Conclusion.NOT_TESTED, "Harmless process only; no security test performed."
        )


def test_app(directory, queue_name):
    return create_app(
        {
            "INSTANCE_PATH": str(directory),
            "TASK_QUEUE": queue_name,
            "BROKER_URL": "redis://127.0.0.1:6379/0",
            "ALLOWED_TARGETS": [SYNTHETIC_SERVICE],
            "TOOL_ADAPTERS": {"runner-self-test": HarmlessAdapter()},
        }
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--confirm-local-broker", action="store_true")
    parser.add_argument("--worker", nargs=2, metavar=("DIRECTORY", "QUEUE"), help=argparse.SUPPRESS)
    args = parser.parse_args()
    if platform.system() != "Linux" or os.geteuid() == 0:
        print("NOT_RUN: requires an unprivileged Linux user and an actual local Redis broker.")
        return 2
    if args.worker:
        directory, queue_name = args.worker
        if not queue_name.startswith("toolkit-selftest-"):
            raise RuntimeError("Refusing non-test queue.")
        app = test_app(directory, queue_name)
        app.extensions["celery"].worker_main(
            [
                "worker",
                "--pool=prefork",
                "--concurrency=1",
                "--loglevel=WARNING",
                "--without-gossip",
                "--without-mingle",
                "--without-heartbeat",
                "--queues",
                queue_name,
            ]
        )
        return 0
    if not args.confirm_local_broker:
        parser.error(
            "Explicitly opt in with --confirm-local-broker; a local Redis must already exist."
        )
    broker = redis.Redis(host="127.0.0.1", port=6379, socket_connect_timeout=1, socket_timeout=1)
    broker.ping()
    queue_name = "toolkit-selftest-" + uuid.uuid4().hex
    with tempfile.TemporaryDirectory(prefix="toolkit-broker-test-") as temporary:
        directory = Path(temporary)
        initialize_config(directory)
        app = test_app(directory, queue_name)
        with app.app_context():
            upgrade()
            account = Account(
                username="SYNTHETIC_TEST_ONLY", password_hash="not-a-login-credential"
            )
            db.session.add(account)
            db.session.flush()
            assessment = Assessment(
                created_by_id=account.id,
                name="SYNTHETIC BROKER TEST ONLY",
                scope_description="No network target is contacted.",
            )
            db.session.add(assessment)
            db.session.flush()
            target = Target(
                assessment_id=assessment.id,
                label="Schema fixture, never contacted",
                kind="network",
                address="127.0.0.1",
                ports=[1],
            )
            db.session.add(target)
            db.session.commit()
            assessment_id, target_id = assessment.id, target.id
        process = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "scripts.broker_smoke",
                "--worker",
                temporary,
                queue_name,
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
            shell=False,
        )
        process_created = psutil.Process(process.pid).create_time()
        try:
            with app.app_context():
                began = time.monotonic()
                scan = enqueue_scan(assessment_id, target_id, "runner-self-test", str(uuid.uuid4()))
                scan_id = scan.id
                admission_seconds = time.monotonic() - began
                deadline = time.monotonic() + 30
                while time.monotonic() < deadline:
                    db.session.expire_all()
                    scan = db.session.get(Scan, scan_id)
                    if scan.status not in {"queued", "running"}:
                        break
                    if process.poll() is not None:
                        raise RuntimeError(
                            "Actual Celery worker exited before completing the test."
                        )
                    time.sleep(0.1)
                assert scan.status == "completed", f"Worker test did not complete: {scan.status}"
                assert scan.result.conclusion == "not_tested"
                assert "HARMLESS_END" in scan.redacted_log
                assert scan.worker_pid != os.getpid()
                print(
                    json.dumps(
                        {
                            "status": "PASSED",
                            "test": "ACTUAL_CELERY_REDIS_HARMLESS_ONLY",
                            "admission_seconds": round(admission_seconds, 4),
                            "conclusion": scan.result.conclusion,
                            "log_cursor": scan.log_cursor,
                            "scanner_integration": "NOT_TESTED",
                        },
                        indent=2,
                    )
                )
        finally:
            from toolkit.runner import terminate_owned_process

            if not terminate_owned_process(process.pid, process_created):
                raise RuntimeError("Could not confirm self-test worker cleanup.")
            process.wait(timeout=5)
            with app.app_context():
                db.session.remove()
                db.engine.dispose()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
