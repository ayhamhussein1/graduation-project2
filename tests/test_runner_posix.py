"""Real POSIX group-cleanup regressions; Windows skips are explicitly NOT_RUN."""

import json
import os
import signal
import sys
import time
from pathlib import Path

import psutil
import pytest

from toolkit.contracts import CommandSpec
from toolkit.runner import run_command

pytestmark = pytest.mark.skipif(
    os.name != "posix",
    reason="NOT_RUN: requires actual POSIX process-group and reparenting semantics",
)
PROGRAM = Path(__file__).parent / "fixtures" / "harmless_program.py"


def is_live(process):
    try:
        return process.is_running() and process.status() != psutil.STATUS_ZOMBIE
    except psutil.NoSuchProcess:
        return False


@pytest.mark.parametrize("ignore_term", [False, True], ids=["sigterm", "sigkill-fallback"])
def test_normal_leader_exit_cleans_reparented_group_with_disconnected_stdout(tmp_path, ignore_term):
    metadata_file = tmp_path / "synthetic-process-identities.json"
    arguments = [str(PROGRAM.resolve()), "posix-reparent-root", "--value", str(metadata_file)]
    if ignore_term:
        arguments.append("--ignore-term")
    spec = CommandSpec(Path(sys.executable).resolve(), tuple(arguments), 10, 4096)
    descendants = []
    identities = []
    reparented = []

    def observe_normal_leader_exit(pid, created_at):
        identities.append((pid, created_at))
        root = psutil.Process(pid)
        deadline = time.monotonic() + 5
        # Intentionally hold the runner's first polling iteration until the
        # leader has exited: normal descendant traversal can no longer find its
        # reparented children. Group membership must drive eventual cleanup.
        while root.status() != psutil.STATUS_ZOMBIE:
            if time.monotonic() >= deadline:
                pytest.fail("Synthetic group leader did not exit normally in time.")
            time.sleep(0.01)
        metadata = json.loads(metadata_file.read_text(encoding="utf-8"))
        assert metadata["group_id"] == pid
        assert metadata["session_id"] == pid
        for key in ("child_pid", "grandchild_pid"):
            process = psutil.Process(metadata[key])
            descendants.append((process, process.create_time()))
            assert is_live(process), "The regression requires live, disconnected descendants."
            assert os.getpgid(process.pid) == pid
            assert os.getsid(process.pid) == pid
        assert descendants[0][0].ppid() != pid
        assert root.children(recursive=True) == []
        reparented.append(True)

    try:
        result = run_command(spec, tmp_path, on_start=observe_normal_leader_exit)
        assert reparented == [True], result.reason
        assert result.pid == identities[0][0]
        assert result.exit_code == 0, "The leader exits successfully without a timeout/cancel."
        # Surviving descendants mean incomplete execution even though the
        # leader's own exit code was zero. Never label that a completed scan.
        assert result.state == "failed" and result.partial
        assert result.reason == "Executable exited while descendants remained."
        assert result.cleanup_confirmed is True
        assert "synthetic root completed" in result.output
        for process, _created_at in descendants:
            assert not is_live(process), f"Owned descendant {process.pid} is still running."
        for process in psutil.process_iter():
            try:
                if os.getpgid(process.pid) == result.pid:
                    assert not is_live(process), "A live member remains in the owned process group."
            except ProcessLookupError:
                continue
    finally:
        # A regression must fail without leaving sleeping fixtures behind.
        # Use saved identities, never a naked PID/group kill after PID reuse.
        for process, created_at in descendants:
            try:
                if process.create_time() == created_at and is_live(process):
                    process.send_signal(signal.SIGKILL)
            except psutil.NoSuchProcess:
                pass
