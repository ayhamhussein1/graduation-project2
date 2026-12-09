"""Runtime ownership/admission tests. All processes and listeners are mocked.

These are not evidence that Redis, Celery, HTTP or SSH ran successfully.
"""

import copy
import json
import signal
import sqlite3
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import psutil
import pytest

from scripts import local_runtime as runtime

BOOT = "ee9d397b-82bb-4b6c-b35f-29c83a6b6efe"
OLD_BOOT = "800413af-0394-422f-8a4d-3b5efcc97981"
NODE = "toolkit-local-0123456789abcdef@fixture-host"


def identity(pid=1234, boot=BOOT):
    return {"pid": pid, "created": 123456.25, "boot_id": boot, "uid": 1000}


def manifest(paths, *, boot=BOOT, roles=runtime.ROLES):
    return {
        "schema": 1,
        "uid": 1000,
        "base": str(paths.base),
        "instance": str(paths.instance),
        "source": str(paths.source),
        "python": str(paths.python),
        "boot_id": boot,
        "worker_node": NODE,
        "state": "running",
        "launch_pending": None,
        "services": {role: identity(1234 + index, boot) for index, role in enumerate(roles)},
    }


@pytest.fixture
def configured(tmp_path, monkeypatch):
    paths = runtime.Paths(tmp_path, tmp_path / "releases" / "fixture", tmp_path / ".venv/python")
    paths.instance.mkdir()
    paths.directory.mkdir()
    monkeypatch.setattr(runtime.os, "geteuid", lambda: 1000, raising=False)
    monkeypatch.setattr(runtime, "boot_id", lambda: BOOT)
    monkeypatch.setattr(runtime, "_private", lambda *_args, **_kwargs: None)
    return paths


@pytest.fixture
def operations(configured, monkeypatch):
    """No test using this fixture can spawn, probe or terminate an actual process."""
    mocks = {}
    for name, result in {
        "_lock": None,
        "_quiescent": None,
        "_manifest": None,
        "_database": 0,
        "_ports": None,
        "_trusted_redis": None,
        "_ready": None,
        "_archive": None,
        "_terminate": None,
        "_probe": True,
    }.items():
        mocks[name] = Mock(return_value=result)
        if name in {"_lock", "_quiescent"}:
            mocks[name].side_effect = lambda *_args: nullcontext()
        monkeypatch.setattr(runtime, name, mocks[name])
    mocks["_live"] = Mock(return_value=False)
    monkeypatch.setattr(runtime, "_live", mocks["_live"])
    mocks["_spawn"] = Mock(side_effect=[identity(201), identity(202), identity(203)])
    monkeypatch.setattr(runtime, "_spawn", mocks["_spawn"])
    snapshots = []
    mocks["_write"] = Mock(side_effect=lambda _paths, value: snapshots.append(copy.deepcopy(value)))
    monkeypatch.setattr(runtime, "_write", mocks["_write"])
    return configured, mocks, snapshots


def test_fresh_start_persists_uncertainty_before_each_process(operations):
    paths, mocks, snapshots = operations
    assert runtime.start(paths) == {
        "status": "running",
        "already_running": False,
        "url": "http://127.0.0.1:5000",
    }
    assert [item["launch_pending"] for item in snapshots] == [
        None,
        "redis",
        None,
        "worker",
        None,
        "web",
        None,
        None,
    ]
    assert snapshots[-1]["state"] == "running"
    assert set(snapshots[-1]["services"]) == set(runtime.ROLES)
    for role, entry in snapshots[-1]["services"].items():
        assert entry["boot_id"] == BOOT
        assert entry["created"] == 123456.25
        assert entry["uid"] == 1000
        assert mocks["_spawn"].call_args_list[runtime.ROLES.index(role)].args[2] == role


def test_restart_after_reboot_archives_stale_manifest_without_signaling(operations):
    paths, mocks, _ = operations
    mocks["_manifest"].return_value = manifest(paths, boot=OLD_BOOT)
    runtime.start(paths)
    mocks["_archive"].assert_called_once_with(paths)
    mocks["_terminate"].assert_not_called()


def test_running_start_is_idempotent_even_with_active_job(operations):
    paths, mocks, _ = operations
    mocks["_manifest"].return_value = manifest(paths)
    mocks["_live"].return_value = True
    mocks["_database"].return_value = 1
    assert runtime.start(paths)["already_running"] is True
    mocks["_spawn"].assert_not_called()
    mocks["_write"].assert_not_called()
    mocks["_terminate"].assert_not_called()


@pytest.mark.parametrize("problem", ["active", "partial", "old-source", "pending", "port"])
def test_start_refuses_ambiguous_or_unsafe_existing_state(operations, problem):
    paths, mocks, _ = operations
    previous = manifest(paths)
    if problem == "active":
        mocks["_database"].return_value = 1
    elif problem == "partial":
        previous["services"].pop("web")
        mocks["_live"].return_value = True
    elif problem == "old-source":
        previous["source"] += "-old"
        mocks["_live"].return_value = True
    elif problem == "pending":
        previous["launch_pending"] = "worker"
    else:
        mocks["_ports"].side_effect = runtime.RuntimeErrorSafe("unowned listener")
    mocks["_manifest"].return_value = previous
    with pytest.raises(runtime.RuntimeErrorSafe):
        runtime.start(paths)
    mocks["_spawn"].assert_not_called()
    mocks["_terminate"].assert_not_called()


def test_readiness_failure_cleans_only_new_owned_services_in_reverse(operations):
    paths, mocks, snapshots = operations
    mocks["_manifest"].return_value = manifest(paths, boot=OLD_BOOT)
    mocks["_ready"].side_effect = [None, runtime.RuntimeErrorSafe("not ready")]
    with pytest.raises(runtime.RuntimeErrorSafe, match="newly owned services were stopped"):
        runtime.start(paths)
    assert [call.args[0]["pid"] for call in mocks["_terminate"].call_args_list] == [202, 201]
    assert snapshots[-1]["state"] == "startup_failed"
    assert mocks["_spawn"].call_count == 2


def test_manifest_write_failure_still_cleans_child_handles(operations):
    paths, mocks, _ = operations
    mocks["_write"].side_effect = [None, None, OSError("disk full"), OSError("disk full")]
    with pytest.raises(runtime.RuntimeErrorSafe, match="newly owned services were stopped"):
        runtime.start(paths)
    mocks["_terminate"].assert_called_once_with(identity(201), BOOT)


def test_stop_holds_admission_lock_and_stops_reverse_order(operations):
    paths, mocks, snapshots = operations
    mocks["_manifest"].return_value = manifest(paths)
    assert runtime.stop(paths)["data_preserved"] is True
    mocks["_quiescent"].assert_called_once_with(paths)
    assert [call.args[0]["pid"] for call in mocks["_terminate"].call_args_list] == [
        1236,
        1235,
        1234,
    ]
    assert snapshots[-1]["state"] == "stopped"


def test_stop_refuses_unknown_jobs_before_any_signal(operations):
    paths, mocks, _ = operations
    mocks["_manifest"].return_value = manifest(paths)
    mocks["_quiescent"].side_effect = runtime.RuntimeErrorSafe("Active or uncertain jobs")
    with pytest.raises(runtime.RuntimeErrorSafe, match="Active or uncertain"):
        runtime.stop(paths)
    mocks["_terminate"].assert_not_called()
    mocks["_write"].assert_not_called()


def test_stop_does_not_guess_launch_gap_identity(operations):
    paths, mocks, _ = operations
    previous = manifest(paths)
    previous["launch_pending"] = "web"
    mocks["_manifest"].return_value = previous
    with pytest.raises(runtime.RuntimeErrorSafe, match="unknown ownership"):
        runtime.stop(paths)
    mocks["_terminate"].assert_not_called()


@pytest.mark.parametrize(
    "boot,created,uid", [(OLD_BOOT, 123456.25, 1000), (BOOT, 42, 1000), (BOOT, 123456.25, 1001)]
)
def test_signal_never_targets_old_boot_reused_pid_or_other_user(monkeypatch, boot, created, uid):
    process = Mock()
    process.create_time.return_value = created
    process.uids.return_value = SimpleNamespace(real=uid)
    process.status.return_value = "running"
    lookup = Mock(return_value=process)
    monkeypatch.setattr(runtime.psutil, "Process", lookup)
    runtime._signal_owned(identity(boot=boot), BOOT)
    process.send_signal.assert_not_called()
    if boot == OLD_BOOT:
        lookup.assert_not_called()


def test_signal_uses_the_verified_psutil_handle(monkeypatch):
    process = Mock()
    process.create_time.return_value = 123456.25
    process.uids.return_value = SimpleNamespace(real=1000)
    process.status.return_value = "running"
    lookup = Mock(return_value=process)
    monkeypatch.setattr(runtime.psutil, "Process", lookup)
    runtime._signal_owned(identity(), BOOT)
    lookup.assert_called_once_with(1234)
    process.send_signal.assert_called_once_with(signal.SIGTERM)


def test_identity_access_denied_is_not_assumed_dead(monkeypatch):
    monkeypatch.setattr(runtime.psutil, "Process", Mock(side_effect=psutil.AccessDenied(1234)))
    with pytest.raises(runtime.RuntimeErrorSafe, match="cannot be verified"):
        runtime._live(identity(), BOOT)


@pytest.mark.parametrize(
    "pid,ip", [(None, "127.0.0.1"), (999, "127.0.0.1"), (1234, "0.0.0.0"), (1234, "::")]
)
def test_port_guard_rejects_unknown_or_public_listener(monkeypatch, pid, ip):
    listener = SimpleNamespace(
        status=psutil.CONN_LISTEN, laddr=SimpleNamespace(port=5000, ip=ip), pid=pid
    )
    monkeypatch.setattr(runtime.psutil, "net_connections", lambda **_: [listener])
    monkeypatch.setattr(runtime, "_live", lambda *_: True)
    with pytest.raises(runtime.RuntimeErrorSafe, match="unowned/non-loopback"):
        runtime._ports({"web": identity()}, BOOT)


def test_unknown_none_pid_with_no_manifest_is_not_adopted(monkeypatch):
    listener = SimpleNamespace(
        status=psutil.CONN_LISTEN, laddr=SimpleNamespace(port=6379, ip="127.0.0.1"), pid=None
    )
    monkeypatch.setattr(runtime.psutil, "net_connections", lambda **_: [listener])
    with pytest.raises(runtime.RuntimeErrorSafe):
        runtime._ports({}, BOOT)


def test_owned_exact_loopback_listener_is_accepted(monkeypatch):
    listener = SimpleNamespace(
        status=psutil.CONN_LISTEN, laddr=SimpleNamespace(port=5000, ip="127.0.0.1"), pid=1234
    )
    monkeypatch.setattr(runtime.psutil, "net_connections", lambda **_: [listener])
    monkeypatch.setattr(runtime, "_live", lambda *_: True)
    runtime._ports({"web": identity()}, BOOT)


def test_readiness_has_bounded_retries_and_does_not_submit_tasks(monkeypatch):
    monkeypatch.setattr(runtime, "_live", lambda *_: True)
    probe = Mock(side_effect=OSError("not ready"))
    monkeypatch.setattr(runtime, "_probe", probe)
    monkeypatch.setattr(runtime.time, "monotonic", Mock(side_effect=[0, 0, 1, 100]))
    monkeypatch.setattr(runtime.time, "sleep", Mock())
    with pytest.raises(runtime.RuntimeErrorSafe, match="startup limit"):
        runtime._ready("worker", identity(), NODE, BOOT)
    assert probe.call_count == 2


@pytest.mark.parametrize("mutation", ["uid", "nan", "role", "node", "schema"])
def test_invalid_manifest_never_establishes_ownership(configured, mutation):
    value = manifest(configured)
    if mutation == "uid":
        value["uid"] = 0
    elif mutation == "nan":
        value["services"]["web"]["created"] = float("nan")
    elif mutation == "role":
        value["services"]["unknown"] = identity()
    elif mutation == "node":
        value.pop("worker_node")
    else:
        value["schema"] = 7
    configured.manifest.write_text(json.dumps(value), encoding="utf-8")
    with pytest.raises(runtime.RuntimeErrorSafe, match="manifest is invalid"):
        runtime._manifest(configured)


def test_existing_manifest_is_read_without_mutation(configured):
    original = json.dumps(manifest(configured)).encode()
    configured.manifest.write_bytes(original)
    assert runtime._manifest(configured)["services"]["web"] == identity(1236)
    assert configured.manifest.read_bytes() == original


def test_fixed_commands_and_environment_preserve_existing_installation(configured, monkeypatch):
    monkeypatch.setenv("PYTHONPATH", "untrusted")
    monkeypatch.setenv("HTTP_PROXY", "http://untrusted")
    commands = runtime._commands(configured, NODE)
    assert commands["redis"][0] == str(runtime.REDIS)
    assert commands["redis"][1:5] == ["--bind", "127.0.0.1", "--port", "6379"]
    assert commands["web"] == [str(configured.python), "-m", "toolkit", "serve", "--port", "5000"]
    assert all("setup" not in command and "migrate" not in command for command in commands.values())
    environment = runtime._environment(configured)
    assert environment["TOOLKIT_INSTANCE_PATH"] == str(configured.instance)
    assert environment["TOOLKIT_BROKER_URL"] == "redis://127.0.0.1:6379/0"
    assert not {"HOME", "PYTHONPATH", "HTTP_PROXY"} & environment.keys()


def seed_database(paths, *, active=False):
    with sqlite3.connect(paths.instance / "toolkit.sqlite") as connection:
        connection.executescript("""
        CREATE TABLE accounts(id INTEGER PRIMARY KEY);
        INSERT INTO accounts VALUES(1);
        CREATE TABLE alembic_version(version_num TEXT NOT NULL);
        INSERT INTO alembic_version VALUES('0005');
        CREATE TABLE scans(id INTEGER PRIMARY KEY, status TEXT, active_slot INTEGER,
                           process_state TEXT);
        """)
        connection.execute(
            "INSERT INTO scans VALUES(1,?,?,?)",
            (
                "running" if active else "completed",
                1 if active else None,
                "registered" if active else "cleaned",
            ),
        )
    (paths.instance / "config.json").write_text(
        json.dumps(
            {"secret_key": "test-only-secret-key-not-an-account" * 2, "allowed_targets": []}
        ),
        encoding="utf-8",
    )


def test_database_check_is_read_only_and_requires_current_migrations(configured):
    paths = runtime.Paths(
        configured.base, Path(__file__).resolve().parent.parent, configured.python
    )
    seed_database(paths)
    original = (paths.instance / "toolkit.sqlite").read_bytes()
    assert runtime._database(paths) == 0
    assert (paths.instance / "toolkit.sqlite").read_bytes() == original
    with sqlite3.connect(paths.instance / "toolkit.sqlite") as connection:
        connection.execute("UPDATE alembic_version SET version_num='0004'")
    with pytest.raises(runtime.RuntimeErrorSafe, match="migrations are not current"):
        runtime._database(paths)


def test_database_is_never_created_implicitly(configured):
    with pytest.raises(runtime.RuntimeErrorSafe, match="could not be verified"):
        runtime._database(configured)
    assert not (configured.instance / "toolkit.sqlite").exists()


@pytest.mark.parametrize("active", [False, True])
def test_quiescent_lock_checks_actual_database_without_changing_rows(configured, active):
    seed_database(configured, active=active)
    before = (configured.instance / "toolkit.sqlite").read_bytes()
    if active:
        with pytest.raises(runtime.RuntimeErrorSafe, match="Active or uncertain"):
            with runtime._quiescent(configured):
                pytest.fail("active jobs must not enter shutdown")
    else:
        with runtime._quiescent(configured):
            # Independent admissions cannot acquire a write transaction during shutdown.
            with sqlite3.connect(configured.instance / "toolkit.sqlite", timeout=0) as other:
                with pytest.raises(sqlite3.OperationalError, match="locked"):
                    other.execute("BEGIN IMMEDIATE")
    assert (configured.instance / "toolkit.sqlite").read_bytes() == before


def test_status_stale_boot_is_stopped_without_signaling_or_writing(operations):
    paths, mocks, _ = operations
    mocks["_manifest"].return_value = manifest(paths, boot=OLD_BOOT)
    outcome = runtime.status(paths)
    assert outcome["status"] == "stopped"
    assert outcome["previous_boot"] is True
    mocks["_probe"].assert_not_called()
    mocks["_write"].assert_not_called()
    mocks["_terminate"].assert_not_called()


def test_runtime_is_linux_non_root_only(monkeypatch):
    monkeypatch.setattr(runtime.sys, "platform", "win32")
    with pytest.raises(runtime.RuntimeErrorSafe, match="ordinary Linux user"):
        runtime.paths()
    monkeypatch.setattr(runtime.sys, "platform", "linux")
    monkeypatch.setattr(runtime.os, "geteuid", lambda: 0, raising=False)
    with pytest.raises(runtime.RuntimeErrorSafe, match="ordinary Linux user"):
        runtime.paths()
