"""Explicit ordinary-user startup for an existing local Kali installation.

No setup, migration, target approval, scan submission or system service install.
Run from the selected source with the base directory's .venv/bin/python.
"""

import argparse
import http.client
import json
import os
import re
import signal
import socket
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
import uuid
from contextlib import closing, contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

import psutil

PROJECT_ROOT = Path(__file__).resolve().parent.parent
REDIS = Path(os.environ.get("TOOLKIT_REDIS_BIN", "/usr/bin/redis-server"))
BROKER = "redis://127.0.0.1:6379/0"
PORTS = {"redis": 6379, "web": 5000}
ROLES = ("redis", "worker", "web")
READY_TIMEOUT = 40
STOP_TIMEOUT = 15


class RuntimeErrorSafe(RuntimeError):
    """Fixed operator-facing messages without credentials or exception details."""


@dataclass(frozen=True)
class Paths:
    base: Path
    source: Path
    python: Path
    instance_dir: Path | None = None
    runtime_dir: Path | None = None

    @property
    def instance(self):
        return self.instance_dir if self.instance_dir is not None else self.base / "instance"

    @property
    def directory(self):
        return self.runtime_dir if self.runtime_dir is not None else self.base / "local-runtime"

    @property
    def manifest(self):
        return self.directory / "processes.json"


def paths():
    if sys.platform != "linux" or not hasattr(os, "geteuid") or os.geteuid() == 0:
        raise RuntimeErrorSafe("Runtime management requires an ordinary Linux user.")
    prefix = Path(sys.prefix).absolute()
    if sys.prefix == sys.base_prefix or prefix.name not in {".venv", "venv"}:
        raise RuntimeErrorSafe("Use the installation's .venv/bin/python interpreter.")
    source = Path(__file__).resolve().parent.parent
    configured_base = os.environ.get("TOOLKIT_BASE_DIR")
    if configured_base:
        base = Path(configured_base).expanduser().resolve()
    else:
        venv_parent = prefix.parent.resolve()
        if source == venv_parent or source.is_relative_to(venv_parent / "releases"):
            base = venv_parent
        else:
            base = source
    if source != base and not source.is_relative_to(base / "releases"):
        raise RuntimeErrorSafe("The source must be the base checkout or one of its releases.")
    configured_instance = os.environ.get("TOOLKIT_INSTANCE_PATH")
    instance_dir = (
        Path(configured_instance).expanduser().resolve() if configured_instance else None
    )
    configured_runtime = os.environ.get("TOOLKIT_RUNTIME_DIR")
    runtime_dir = Path(configured_runtime).expanduser().resolve() if configured_runtime else None
    return Paths(
        base,
        source,
        Path(sys.executable).absolute(),
        instance_dir=instance_dir,
        runtime_dir=runtime_dir,
    )


def boot_id():
    try:
        return str(uuid.UUID(Path("/proc/sys/kernel/random/boot_id").read_text().strip()))
    except (OSError, ValueError) as exc:
        raise RuntimeErrorSafe("The Linux boot identity could not be read.") from exc


def _private(path, *, directory=False):
    info = path.lstat()
    correct_type = stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)
    if (
        not correct_type
        or info.st_uid != os.geteuid()
        or info.st_mode & 0o077
        or (not directory and info.st_nlink != 1)
    ):
        raise RuntimeErrorSafe("Runtime and instance files must be private, owned regular paths.")


def _prepare(paths):
    paths.directory.mkdir(mode=0o700, exist_ok=True)
    _private(paths.directory, directory=True)
    _private(paths.instance, directory=True)
    _private(paths.instance / "config.json")
    _private(paths.instance / "toolkit.sqlite")


@contextmanager
def _lock(paths):
    import fcntl

    _prepare(paths)
    descriptor = os.open(
        paths.directory / "manager.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600
    )
    try:
        _private(paths.directory / "manager.lock")
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise RuntimeErrorSafe("Another runtime operation is in progress.") from exc
        yield
    finally:
        os.close(descriptor)


def _connect(paths, *, writable=False):
    database = paths.instance / "toolkit.sqlite"
    # mode=ro/rw never creates or replaces a database.
    return sqlite3.connect(
        database.as_uri() + ("?mode=rw" if writable else "?mode=ro"), uri=True, timeout=2
    )


def _database(paths):
    from alembic.script import ScriptDirectory
    from alembic.util import CommandError

    from toolkit.config import load_config

    try:
        _private(paths.instance, directory=True)
        _private(paths.instance / "config.json")
        _private(paths.instance / "toolkit.sqlite")
        if not load_config(paths.instance):
            raise ValueError("Missing existing configuration")
        head = ScriptDirectory(str(paths.source / "migrations")).get_current_head()
        with closing(_connect(paths)) as connection:
            revisions = [
                row[0] for row in connection.execute("SELECT version_num FROM alembic_version")
            ]
            if revisions != [head]:
                raise RuntimeErrorSafe(
                    "Database migrations are not current; migrate explicitly before startup."
                )
            accounts = connection.execute("SELECT count(*) FROM accounts").fetchone()[0]
            if accounts < 1:
                raise RuntimeErrorSafe(
                    "The existing instance has no local account; run setup explicitly."
                )
            return _active(connection)
    except (OSError, sqlite3.Error, ValueError, CommandError) as exc:
        raise RuntimeErrorSafe(
            "Existing configuration/database could not be verified; no setup was performed."
        ) from exc


def _active(connection):
    return connection.execute(
        "SELECT count(*) FROM scans WHERE status IN ('queued','running') "
        "OR active_slot IS NOT NULL OR process_state IN ('launch_pending','registered')"
    ).fetchone()[0]


@contextmanager
def _quiescent(paths):
    """Prevent new admissions while stopping; never change a database row."""
    connection = _connect(paths, writable=True)
    try:
        connection.execute("BEGIN IMMEDIATE")
        if _active(connection):
            raise RuntimeErrorSafe(
                "Active or uncertain jobs exist; cancel/recover them before stopping."
            )
        yield
    except sqlite3.Error as exc:
        raise RuntimeErrorSafe(
            "Job state could not be locked and verified; no process was stopped."
        ) from exc
    finally:
        connection.rollback()
        connection.close()


def _manifest(paths):
    if not paths.manifest.exists():
        if paths.manifest.is_symlink():
            raise RuntimeErrorSafe("The runtime manifest is not a regular file.")
        return None
    _private(paths.manifest)
    try:
        if paths.manifest.stat().st_size > 65536:
            raise ValueError
        value = json.loads(paths.manifest.read_text(encoding="utf-8"))
        if (
            value.get("schema") != 1
            or value.get("uid") != os.geteuid()
            or value.get("base") != str(paths.base)
            or value.get("instance") != str(paths.instance)
            or not isinstance(value.get("services"), dict)
            or set(value["services"]) - set(ROLES)
            or value.get("launch_pending") not in (None, *ROLES)
            or not isinstance(value.get("source"), str)
            or not isinstance(value.get("python"), str)
            or value.get("state") not in {"starting", "running", "startup_failed", "stopped"}
            or not isinstance(value.get("worker_node"), str)
            or not re.fullmatch(
                r"toolkit-local-[0-9a-f]{16}@[A-Za-z0-9_.-]{1,100}", value["worker_node"]
            )
        ):
            raise ValueError
        uuid.UUID(value["boot_id"])
        for entry in value["services"].values():
            if (
                type(entry.get("pid")) is not int
                or entry["pid"] <= 1
                or type(entry.get("created")) not in (int, float)
                or not 0 < entry["created"] < 1e12
                or entry.get("boot_id") != value["boot_id"]
                or entry.get("uid") != os.geteuid()
            ):
                raise ValueError
        return value
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        raise RuntimeErrorSafe(
            "The runtime manifest is invalid; no process ownership is assumed."
        ) from exc


def _write(paths, value):
    descriptor, temporary = tempfile.mkstemp(
        prefix=".processes-", suffix=".json", dir=paths.directory
    )
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            json.dump(value, stream, indent=2, allow_nan=False)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, paths.manifest)
        directory_fd = os.open(paths.directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def _archive(paths):
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")
    destination = paths.directory / f"processes-{stamp}-{uuid.uuid4().hex[:8]}.json"
    with os.fdopen(
        os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb"
    ) as stream:
        stream.write(paths.manifest.read_bytes())
        stream.flush()
        os.fsync(stream.fileno())


def _identity(process, current_boot):
    return {
        "pid": process.pid,
        "created": process.create_time(),
        "boot_id": current_boot,
        "uid": os.geteuid(),
    }


def _live(entry, current_boot):
    if entry["boot_id"] != current_boot:
        return False
    try:
        process = psutil.Process(entry["pid"])
        return (
            process.create_time() == entry["created"]
            and process.uids().real == entry["uid"]
            and process.status() != psutil.STATUS_ZOMBIE
        )
    except psutil.NoSuchProcess:
        return False
    except psutil.AccessDenied as exc:
        raise RuntimeErrorSafe(
            "A recorded process identity cannot be verified; refusing to signal it."
        ) from exc


def _ports(services, current_boot):
    expected = {
        port: services[role]["pid"]
        for role, port in PORTS.items()
        if role in services and _live(services[role], current_boot)
    }
    try:
        listeners = psutil.net_connections(kind="inet")
    except psutil.AccessDenied as exc:
        raise RuntimeErrorSafe("Port ownership cannot be verified; startup is refused.") from exc
    for item in listeners:
        if item.status == psutil.CONN_LISTEN and item.laddr.port in PORTS.values():
            if (
                item.pid is None
                or item.laddr.port not in expected
                or item.pid != expected[item.laddr.port]
                or item.laddr.ip != "127.0.0.1"
            ):
                raise RuntimeErrorSafe(
                    "Port 5000 or 6379 has an unowned/non-loopback listener; "
                    "no process was adopted."
                )


def _commands(paths, node):
    return {
        "redis": [
            str(REDIS),
            "--bind",
            "127.0.0.1",
            "--port",
            "6379",
            "--protected-mode",
            "yes",
            "--daemonize",
            "no",
            "--save",
            "",
            "--appendonly",
            "no",
            "--dir",
            str(paths.directory),
        ],
        "worker": [
            str(paths.python),
            "-m",
            "scripts.local_runtime",
            "--worker",
            "--worker-node",
            node,
        ],
        "web": [str(paths.python), "-m", "toolkit", "serve", "--port", "5000"],
    }


def _environment(paths):
    return {
        "PATH": "/usr/bin:/bin",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "PYTHONUNBUFFERED": "1",
        "PYTHONNOUSERSITE": "1",
        "TOOLKIT_INSTANCE_PATH": str(paths.instance),
        "TOOLKIT_BROKER_URL": BROKER,
    }


def _spawn(paths, command, role, current_boot):
    logfile = paths.directory / f"{role}.log"
    descriptor = os.open(logfile, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "ab", buffering=0) as stream:
        _private(logfile)
        process = subprocess.Popen(
            command,
            cwd=paths.source,
            env=_environment(paths),
            stdin=subprocess.DEVNULL,
            stdout=stream,
            stderr=subprocess.STDOUT,
            start_new_session=True,
            shell=False,
        )
        try:
            entry = _identity(psutil.Process(process.pid), current_boot)
        except psutil.Error as exc:
            # Popen is our child handle; never guess ownership using a later PID lookup.
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=STOP_TIMEOUT)
            raise RuntimeErrorSafe(
                "A new service exited before its identity could be recorded."
            ) from exc
    return entry


def _probe(role, node):
    if role == "redis":
        import redis

        with redis.Redis(
            host="127.0.0.1", port=6379, socket_connect_timeout=1, socket_timeout=1
        ) as client:
            return client.ping() is True
    if role == "worker":
        from celery import Celery

        with Celery("toolkit-runtime-readiness", broker=BROKER) as client:
            client.conf.update(
                broker_connection_timeout=1,
                broker_connection_retry=False,
                broker_transport_options={
                    "socket_connect_timeout": 1,
                    "socket_timeout": 1,
                    "max_retries": 0,
                },
            )
            replies = client.control.ping(destination=[node], timeout=1)
            return any(reply.get(node, {}).get("ok") == "pong" for reply in replies)
    connection = http.client.HTTPConnection("127.0.0.1", 5000, timeout=1)
    try:
        connection.request("GET", "/login", headers={"Host": "127.0.0.1:5000"})
        response = connection.getresponse()
        return response.status == 200 and b"Penetration Testing Toolkit" in response.read(65536)
    finally:
        connection.close()


def _ready(role, entry, node, current_boot):
    deadline = time.monotonic() + READY_TIMEOUT
    while time.monotonic() < deadline:
        if not _live(entry, current_boot):
            raise RuntimeErrorSafe(
                f"The {role} service exited before readiness; review its private log."
            )
        try:
            if _probe(role, node):
                return
        except Exception:
            pass  # Bounded readiness retry, never task publication or scan retry.
        time.sleep(0.2)
    raise RuntimeErrorSafe(f"The {role} service did not become ready within the startup limit.")


def _terminate(entry, current_boot):
    if not _live(entry, current_boot):
        return
    process = _owned_process(entry, current_boot)
    if process is None:
        return
    try:
        children = [_identity(child, current_boot) for child in process.children(recursive=True)]
    except psutil.NoSuchProcess:
        children = []
    owned = [entry, *children]
    _signal_owned(entry, current_boot)
    deadline = time.monotonic() + STOP_TIMEOUT
    while time.monotonic() < deadline:
        if not any(_live(item, current_boot) for item in owned):
            return
        time.sleep(0.1)
    # Signal only descendants captured while ownership was known, after the
    # parent's graceful shutdown deadline. No process-name or global group kill.
    for child in children:
        _signal_owned(child, current_boot)
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        if not any(_live(item, current_boot) for item in owned):
            return
        time.sleep(0.1)
    raise RuntimeErrorSafe(
        "Owned service termination is unconfirmed; metadata and logs were retained."
    )


def _owned_process(entry, current_boot):
    """Keep the verified psutil handle so send_signal also checks PID reuse."""
    if entry["boot_id"] != current_boot:
        return None
    try:
        process = psutil.Process(entry["pid"])
        if (
            process.create_time() != entry["created"]
            or process.uids().real != entry["uid"]
            or process.status() == psutil.STATUS_ZOMBIE
        ):
            return None
        return process
    except psutil.NoSuchProcess:
        return None


def _signal_owned(entry, current_boot):
    process = _owned_process(entry, current_boot)
    if process is not None:
        try:
            process.send_signal(signal.SIGTERM)
        except psutil.NoSuchProcess:
            pass


def _trusted_redis():
    if not REDIS.is_file() or not os.access(REDIS, os.X_OK):
        raise RuntimeErrorSafe(
            "The installed /usr/bin/redis-server is unavailable; nothing was installed."
        )
    for path in (REDIS.resolve(), *REDIS.resolve().parents):
        metadata = path.stat()
        if metadata.st_uid != 0 or metadata.st_mode & 0o022 or os.access(path, os.W_OK):
            raise RuntimeErrorSafe(
                "The installed Redis executable must be root-owned and non-writable."
            )


def start(paths):
    with _lock(paths):
        current_boot = boot_id()
        previous = _manifest(paths)
        services = previous["services"] if previous else {}
        live = {role for role, entry in services.items() if _live(entry, current_boot)}
        _ports(services, current_boot)
        _database(paths)
        if previous and previous["boot_id"] == current_boot and previous.get("launch_pending"):
            raise RuntimeErrorSafe(
                "A previous launch has unknown ownership; inspect it before restarting."
            )
        if live:
            if live != set(ROLES) or previous["source"] != str(paths.source):
                raise RuntimeErrorSafe(
                    "A partial or older-source runtime is still owned; "
                    "stop it safely before starting."
                )
            for role in ROLES:
                _ready(role, services[role], previous["worker_node"], current_boot)
            return {"status": "running", "already_running": True, "url": "http://127.0.0.1:5000"}
        if _database(paths):
            raise RuntimeErrorSafe(
                "Active or uncertain saved jobs exist; "
                "recover them explicitly before fresh startup."
            )
        _trusted_redis()
        if previous:
            _archive(paths)
        node = "toolkit-local-" + uuid.uuid4().hex[:16] + "@" + socket.gethostname()
        manifest = {
            "schema": 1,
            "uid": os.geteuid(),
            "base": str(paths.base),
            "instance": str(paths.instance),
            "source": str(paths.source),
            "python": str(paths.python),
            "boot_id": current_boot,
            "worker_node": node,
            "state": "starting",
            "launch_pending": None,
            "services": {},
        }
        _write(paths, manifest)
        spawned = []
        try:
            for role, command in _commands(paths, node).items():
                manifest["launch_pending"] = role
                _write(
                    paths, manifest
                )  # A crash before PID persistence remains explicitly uncertain.
                entry = _spawn(paths, command, role, current_boot)
                spawned.append(entry)
                manifest["services"][role] = entry
                manifest["launch_pending"] = None
                _write(paths, manifest)
                _ready(role, entry, node, current_boot)
                _ports(manifest["services"], current_boot)
            manifest["state"] = "running"
            _write(paths, manifest)
        except Exception:
            manifest["state"] = "startup_failed"
            try:
                _write(paths, manifest)
            except OSError:
                pass  # Earlier durable launch marker stays uncertain; still clean our children.
            with _quiescent(paths):
                for entry in reversed(spawned):
                    _terminate(entry, current_boot)
            raise RuntimeErrorSafe(
                "Startup failed; newly owned services were stopped. Review private logs."
            ) from None
        return {"status": "running", "already_running": False, "url": "http://127.0.0.1:5000"}


def status(paths):
    _database(paths)
    manifest = _manifest(paths)
    if manifest is None:
        _ports({}, boot_id())
        return {"status": "stopped", "services": {}, "active_jobs": _database(paths)}
    current_boot = boot_id()
    services = {
        role: {"pid": entry["pid"], "alive": _live(entry, current_boot)}
        for role, entry in manifest["services"].items()
    }
    _ports(manifest["services"], current_boot)
    ready = {}
    for role in ROLES:
        try:
            ready[role] = bool(
                services.get(role, {}).get("alive") and _probe(role, manifest["worker_node"])
            )
        except Exception:
            ready[role] = False
    uncertain = manifest["boot_id"] == current_boot and bool(manifest.get("launch_pending"))
    return {
        "status": "uncertain"
        if uncertain
        else "running"
        if all(ready.values())
        else "stopped"
        if not any(v["alive"] for v in services.values())
        else "degraded",
        "services": services,
        "ready": ready,
        "active_jobs": _database(paths),
        "previous_boot": manifest["boot_id"] != current_boot,
        "source": manifest["source"],
    }


def stop(paths):
    with _lock(paths):
        _database(paths)
        manifest = _manifest(paths)
        current_boot = boot_id()
        _ports(manifest["services"] if manifest else {}, current_boot)
        if manifest and manifest["boot_id"] == current_boot and manifest.get("launch_pending"):
            raise RuntimeErrorSafe(
                "A previous launch has unknown ownership; no process was stopped."
            )
        with _quiescent(paths):
            if manifest:
                for role in reversed(ROLES):
                    if role in manifest["services"]:
                        _terminate(manifest["services"][role], current_boot)
                manifest["state"] = "stopped"
                _write(paths, manifest)
        return {"status": "stopped", "data_preserved": True}


def worker(paths, node):
    if not re.fullmatch(r"toolkit-local-[0-9a-f]{16}@[A-Za-z0-9_.-]{1,100}", node or ""):
        raise RuntimeErrorSafe("Invalid internal worker identity.")
    from toolkit import create_app

    _database(paths)
    app = create_app({"INSTANCE_PATH": str(paths.instance), "BROKER_URL": BROKER})
    app.extensions["celery"].worker_main(
        [
            "worker",
            "--pool=prefork",
            "--concurrency=1",
            "--loglevel=WARNING",
            "--without-gossip",
            "--without-mingle",
            "--without-heartbeat",
            "--hostname",
            node,
            "--queues",
            "toolkit",
        ]
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("start", "status", "stop"), nargs="?")
    parser.add_argument("--worker", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--worker-node", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if not args.command and not args.worker:
        parser.error("Choose start, status or stop.")
    try:
        configuration = paths()
        if args.worker:
            worker(configuration, args.worker_node)
            return 0
        outcome = {"start": start, "status": status, "stop": stop}[args.command](configuration)
        print(json.dumps(outcome, indent=2))
        return 0 if outcome["status"] in {"running", "stopped"} else 1
    except RuntimeErrorSafe as exc:
        print(json.dumps({"status": "refused", "reason": str(exc)}))
        return 1
    except (OSError, sqlite3.Error, psutil.Error):
        print(
            json.dumps(
                {
                    "status": "refused",
                    "reason": "Runtime operation failed; "
                    "existing data and ownership records were retained.",
                }
            )
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
