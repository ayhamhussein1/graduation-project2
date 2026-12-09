"""Real harmless local children exercise the runner; no scanning/network tests."""

import re
import sys
import time
from pathlib import Path

import psutil
import pytest

import toolkit.runner as runner
from toolkit.contracts import CommandSpec
from toolkit.runner import run_command, terminate_owned_process

PROGRAM = Path(__file__).parent / "fixtures" / "harmless_program.py"


def command(mode, *, timeout=3, cap=8192, secrets=(), value=None):
    arguments = [str(PROGRAM.resolve()), mode]
    if value is not None:
        arguments += ["--value", value]
    return CommandSpec(Path(sys.executable).resolve(), tuple(arguments), timeout, cap, secrets)


def assert_dead(pid):
    try:
        process = psutil.Process(pid)
        assert not process.is_running() or process.status() == psutil.STATUS_ZOMBIE
    except psutil.NoSuchProcess:
        pass


def test_real_process_emits_gradual_redacted_snapshots_and_identity(tmp_path):
    snapshots, identities, observed_running = [], [], []

    def started(pid, created_at):
        identities.append((pid, created_at))
        assert psutil.Process(pid).create_time() == created_at

    def output(snapshot):
        snapshots.append(snapshot)
        observed_running.append(psutil.pid_exists(identities[0][0]))

    result = run_command(command("gradual"), tmp_path, on_output=output, on_start=started)
    assert result.state == "completed"
    assert result.exit_code == 0 and result.partial is False and result.reason is None
    assert len(identities) == 1 and result.pid == identities[0][0]
    assert len(snapshots) >= 2 and any(observed_running)
    assert snapshots[-1] == result.output
    assert "synthetic phase one" in snapshots[0]
    assert "synthetic complete" in result.output
    assert_dead(result.pid)
    assert list(tmp_path.iterdir()) == []


def test_runtime_timeout_kills_actual_process_and_preserves_partial_output(tmp_path):
    started = time.monotonic()
    result = run_command(command("sleep", timeout=1), tmp_path)
    assert result.state == "timed_out" and result.partial
    assert result.reason == "Runtime limit exceeded."
    assert "synthetic started" in result.output
    assert time.monotonic() - started < 4
    assert_dead(result.pid)


@pytest.mark.parametrize("terminal", ["cancelled", "timed_out"])
def test_cancellation_and_timeout_kill_actual_child_and_grandchild(tmp_path, terminal):
    snapshots = []
    result = run_command(
        command("tree", timeout=2),
        tmp_path,
        should_cancel=lambda: (
            terminal == "cancelled" and any("GRANDCHILD_PID" in snapshot for snapshot in snapshots)
        ),
        on_output=snapshots.append,
    )
    assert result.state == terminal and result.partial
    children = re.findall(r"(?:ROOT|CHILD|GRANDCHILD)_PID (\d+)", result.output)
    assert len(children) == 3, result.output
    for pid in children:
        assert_dead(int(pid))


def test_no_newline_flood_hits_byte_limit_without_unbounded_output(tmp_path):
    snapshots = []
    started = time.monotonic()
    result = run_command(command("flood", cap=1024), tmp_path, on_output=snapshots.append)
    assert result.state == "failed" and result.partial
    assert result.reason == "Output limit exceeded."
    assert len(result.output.encode()) <= 1024
    assert all(len(snapshot.encode()) <= 1024 for snapshot in snapshots)
    assert time.monotonic() - started < 4
    assert_dead(result.pid)
    assert list(tmp_path.iterdir()) == []


def test_nonzero_exit_is_failed_and_never_a_clean_conclusion(tmp_path):
    result = run_command(command("nonzero"), tmp_path)
    assert result.state == "failed" and result.exit_code == 7 and result.partial
    assert result.reason == "Command exited with a nonzero status."
    assert "synthetic partial evidence" in result.output


def test_missing_binary_fails_without_launch_or_leaking_path(tmp_path):
    missing = tmp_path / "TEST_ONLY_PRIVATE_MISSING_BINARY"
    result = run_command(CommandSpec(missing, (), 1, 100), tmp_path)
    assert result.state == "failed" and result.pid is None and result.partial
    assert result.output == ""
    assert "TEST_ONLY_PRIVATE" not in result.reason


def test_cancel_before_launch_does_not_start_any_process(tmp_path):
    identities = []
    result = run_command(
        command("sleep"),
        tmp_path,
        should_cancel=lambda: True,
        on_start=lambda *identity: identities.append(identity),
    )
    assert result.state == "cancelled" and result.pid is None
    assert identities == []


def test_partial_pending_line_retained_when_cancelled(tmp_path):
    started = time.monotonic()
    snapshots = []
    result = run_command(
        command("pending"),
        tmp_path,
        should_cancel=lambda: time.monotonic() - started > 0.5,
        on_output=snapshots.append,
    )
    assert result.state == "cancelled" and result.partial
    assert result.output == "synthetic pending partial evidence"
    assert snapshots == [result.output]
    assert_dead(result.pid)


def test_split_known_and_pattern_secrets_never_reach_any_callback_or_output(tmp_path):
    snapshots = []
    result = run_command(
        command("secrets", secrets=("TEST_ONLY_SPLIT_SECRET_91", "TEST_ONLY_PENDING_SECRET_97")),
        tmp_path,
        on_output=snapshots.append,
    )
    assert result.state == "completed"
    assert "synthetic public evidence" in result.output
    assert "[REDACTED]" in result.output
    for snapshot in [*snapshots, result.output]:
        for canary in (
            "TEST_ONLY_SPLIT",
            "TEST_ONLY_PASSWORD",
            "TEST_ONLY_COOKIE",
            "TEST_ONLY_AUTH",
            "TEST_ONLY_TOKEN",
            "TEST_ONLY_URL_PASSWORD",
            "TEST_ONLY_PENDING",
        ):
            assert canary not in snapshot
    assert list(tmp_path.iterdir()) == []


def test_multiline_known_secret_is_withheld_until_safe_redaction(tmp_path):
    snapshots = []
    result = run_command(
        command(
            "multiline-secret", secrets=("TEST_ONLY_MULTILINE_FIRST\nTEST_ONLY_MULTILINE_SECOND",)
        ),
        tmp_path,
        on_output=snapshots.append,
    )
    assert result.state == "completed"
    assert snapshots == ["[REDACTED]\n"]
    assert result.output == snapshots[0]


def test_truncated_secret_at_output_limit_is_redacted(tmp_path):
    secret = "TEST_ONLY_LONG_KNOWN_SECRET_1234567890"
    result = run_command(command("literal", cap=20, value=secret, secrets=(secret,)), tmp_path)
    assert result.state == "failed" and result.partial
    assert result.reason == "Output limit exceeded."
    assert "TEST_ONLY" not in result.output
    assert len(result.output.encode()) <= 20


def test_shell_metacharacters_are_literal_arguments(tmp_path):
    literal = "TEST_ONLY ; & echo NOT_A_SHELL $(whoami) | > marker"
    result = run_command(command("literal", value=literal), tmp_path)
    assert result.state == "completed"
    assert result.output == literal + "\n"
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("invalid", ["relative", "missing"])
def test_unowned_working_directory_forms_are_rejected(tmp_path, invalid):
    directory = Path("relative") if invalid == "relative" else tmp_path / "missing"
    result = run_command(command("gradual"), directory)
    assert result.state == "failed" and result.pid is None
    assert result.reason == "An existing private application working directory is required."


def test_observer_failure_kills_running_process_without_exposing_exception(tmp_path):
    def reject_output(snapshot):
        raise RuntimeError("TEST_ONLY_SECRET_IN_EXCEPTION")

    result = run_command(command("sleep"), tmp_path, on_output=reject_output)
    assert result.state == "failed" and result.partial
    assert result.reason == "Execution tracking or observer failed."
    assert "TEST_ONLY_SECRET" not in result.reason + result.output
    assert_dead(result.pid)


def test_start_recording_failure_cleans_up_actual_process(tmp_path):
    def reject_identity(pid, created_at):
        raise RuntimeError("TEST_ONLY_SECRET_IN_START_EXCEPTION")

    result = run_command(command("sleep"), tmp_path, on_start=reject_identity)
    assert result.state == "failed" and result.partial and result.cleanup_confirmed
    assert "TEST_ONLY_SECRET" not in result.reason + result.output
    assert_dead(result.pid)


def test_cleanup_uncertainty_is_reported_instead_of_claiming_cancellation(tmp_path, monkeypatch):
    real_terminate_tree = runner._terminate_tree

    def uncertain_after_actual_cleanup(*args, **kwargs):
        # Real fixture children still die; simulate the inability to prove that.
        assert real_terminate_tree(*args, **kwargs)
        return False

    monkeypatch.setattr(runner, "_terminate_tree", uncertain_after_actual_cleanup)
    started = time.monotonic()
    result = run_command(
        command("sleep"),
        tmp_path,
        should_cancel=lambda: time.monotonic() - started > 0.3,
    )
    assert result.state == "failed" and result.partial
    assert result.cleanup_confirmed is False
    assert result.reason == "Process-tree termination could not be confirmed."
    assert_dead(result.pid)


def test_access_denied_is_unknown_liveness_never_confirmed_dead():
    class UnknownProcess:
        def is_running(self):
            raise psutil.AccessDenied(pid=12345678)

    assert runner._alive(UnknownProcess()) is True


def test_identity_mismatch_never_terminates_reused_pid(monkeypatch):
    class DifferentProcess:
        def __init__(self, pid):
            self.pid = pid

        def create_time(self):
            return 1234.5

        def terminate(self):
            pytest.fail("Mismatched process identity must not be terminated.")

    monkeypatch.setattr("toolkit.runner.psutil.Process", DifferentProcess)
    assert terminate_owned_process(12345678, 999.9) is False


def test_recovery_can_terminate_a_verified_actual_process_tree(tmp_path):
    identities = []
    snapshots = []
    recovered = []

    def output(snapshot):
        snapshots.append(snapshot)
        if "GRANDCHILD_PID" in snapshot and not recovered:
            recovered.append(terminate_owned_process(*identities[0]))

    result = run_command(
        command("tree"),
        tmp_path,
        on_output=output,
        on_start=lambda *identity: identities.append(identity),
    )
    assert recovered == [True]
    assert result.state == "failed" and result.partial
    children = re.findall(r"(?:ROOT|CHILD|GRANDCHILD)_PID (\d+)", result.output)
    assert len(children) == 3
    for pid in children:
        assert_dead(int(pid))
