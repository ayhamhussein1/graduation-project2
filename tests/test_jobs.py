"""Job integration with harmless children; never verifies a live Celery/Redis broker."""

import socket
import sys
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import psutil
import pytest
from celery import Celery
from celery.signals import worker_ready

from toolkit import jobs
from toolkit.contracts import CommandSpec, Conclusion, ParsedResult, Profile
from toolkit.extensions import db
from toolkit.models import Account, Assessment, Scan, Target, utcnow

PROFILE_NAME = "runner-self-test"
SECRET_CANARY = "TEST_ONLY_CANARY_do_not_persist_82"


class HarmlessAdapter:
    """Test-only fixed Python program; target input is never used by the child."""

    name = PROFILE_NAME
    version = "TEST_ONLY-1"
    parser_version = "TEST_ONLY-1"

    def __init__(self):
        self.profile = Profile(PROFILE_NAME, PROFILE_NAME, "network", 5, max_output_bytes=4096)
        self.code = "print('TEST_ONLY harmless child completed', flush=True)"
        self.build_calls = 0
        self.parse_calls = 0
        self.parser_mode = None

    def build_command(self, target, profile, work_dir):
        self.build_calls += 1
        return CommandSpec(
            Path(sys.executable).resolve(),
            ("-u", "-c", self.code),
            profile.timeout_seconds,
            profile.max_output_bytes,
            (SECRET_CANARY,),
        )

    def parse(self, output, *, source_id, tool_version):
        self.parse_calls += 1
        if self.parser_mode == "raise":
            raise ValueError(f"Synthetic parser error with {SECRET_CANARY}")
        if self.parser_mode == "error":
            return ParsedResult(
                Conclusion.INCONCLUSIVE,
                "Synthetic invalid output.",
                parse_error="Synthetic parser rejection",
            )
        return ParsedResult(Conclusion.NOT_TESTED, "Harmless test; no security conclusion.")


@pytest.fixture(autouse=True)
def forbid_network_and_implicit_broker(monkeypatch):
    def forbidden(*_args, **_kwargs):
        pytest.fail("Job unit/integration tests must not contact a network service or broker.")

    monkeypatch.setattr(socket.socket, "connect", forbidden)
    monkeypatch.setattr("toolkit.tasks.publish_scan", forbidden)


@pytest.fixture
def job_scope(app):
    adapter = HarmlessAdapter()
    app.config["TOOL_ADAPTERS"] = {PROFILE_NAME: adapter}
    app.config["ALLOWED_TARGETS"] = [
        {"kind": "network", "address": "127.0.0.1", "ports": str(port)} for port in (18080, 18081)
    ]
    with app.app_context():
        account = db.session.scalar(db.select(Account))
        assessment = Assessment(
            created_by_id=account.id,
            name="Synthetic runner assessment",
            scope_description="Only a harmless Python child is executed. No service is contacted.",
        )
        db.session.add(assessment)
        db.session.flush()
        targets = [
            Target(
                assessment_id=assessment.id,
                label="Synthetic scope record; the child ignores this address",
                kind="network",
                address="127.0.0.1",
                ports=[port],
            )
            for port in (18080, 18081)
        ]
        db.session.add_all(targets)
        db.session.commit()
        return SimpleNamespace(
            app=app,
            adapter=adapter,
            assessment_id=assessment.id,
            target_id=targets[0].id,
            second_target_id=targets[1].id,
        )


def enqueue(scope, *, key=None, publisher=None, target_id=None):
    return jobs.enqueue_scan(
        scope.assessment_id,
        scope.target_id if target_id is None else target_id,
        PROFILE_NAME,
        key or str(uuid.uuid4()),
        publisher=publisher if publisher is not None else Mock(),
    )


def test_default_empty_adapter_registry_rejects_without_queueing(job_scope):
    job_scope.app.config["TOOL_ADAPTERS"] = {}
    publisher = Mock()
    with job_scope.app.app_context():
        with pytest.raises(ValueError, match="not available"):
            enqueue(job_scope, publisher=publisher)
        assert db.session.scalar(db.select(db.func.count()).select_from(Scan)) == 0
    publisher.assert_not_called()


def test_queue_record_is_durable_before_publish_and_same_request_is_idempotent(job_scope):
    key = str(uuid.uuid4())

    def publish(scan_id, task_id):
        with job_scope.app.app_context():
            stored = db.session.get(Scan, scan_id)
            assert (stored.status, stored.task_id, stored.active_slot) == ("queued", task_id, 1)
            assert stored.result is None
            assert stored.started_at is None

    publisher = Mock(side_effect=publish)
    with job_scope.app.app_context():
        first = enqueue(job_scope, key=key, publisher=publisher)
        second = enqueue(job_scope, key=key, publisher=publisher)
        assert first.id == second.id
        assert first.status == "queued"
        assert db.session.scalar(db.select(db.func.count()).select_from(Scan)) == 1
    assert job_scope.adapter.build_calls == 0
    publisher.assert_called_once()


def test_submission_key_cannot_be_reused_for_different_target(job_scope):
    key = str(uuid.uuid4())
    with job_scope.app.app_context():
        enqueue(job_scope, key=key)
        with pytest.raises(ValueError, match="different request"):
            enqueue(job_scope, key=key, target_id=job_scope.second_target_id)


def test_second_active_job_is_busy_and_cancellation_releases_capacity(job_scope):
    with job_scope.app.app_context():
        first = enqueue(job_scope)
        with pytest.raises(jobs.BusyError):
            enqueue(job_scope, target_id=job_scope.second_target_id)
        jobs.request_cancellation(first.id)
        replacement = enqueue(job_scope, target_id=job_scope.second_target_id)
        assert replacement.id != first.id
        assert replacement.status == "queued"


def test_publish_failure_redacts_exception_releases_slot_and_rejects_late_delivery(job_scope):
    publisher = Mock(side_effect=RuntimeError(f"redis password={SECRET_CANARY}"))
    with job_scope.app.app_context():
        with pytest.raises(jobs.QueueUnavailable) as failure:
            enqueue(job_scope, publisher=publisher)
        scan = db.session.scalars(db.select(Scan)).one()
        assert scan.status == "failed"
        assert scan.active_slot is None
        assert scan.finished_at
        assert SECRET_CANARY not in str(failure.value) + scan.failure_reason + scan.redacted_log
        assert jobs.execute_scan(scan.id, scan.task_id) is False
        assert scan.result is None
    assert job_scope.adapter.build_calls == 0


def test_wrong_delivery_id_and_duplicate_delivery_cannot_execute_twice(job_scope):
    with job_scope.app.app_context():
        scan = enqueue(job_scope)
        assert jobs.execute_scan(scan.id, "wrong-task-id") is False
        assert job_scope.adapter.build_calls == 0
        assert jobs.execute_scan(scan.id, scan.task_id) is True
        assert jobs.execute_scan(scan.id, scan.task_id) is False
        db.session.refresh(scan)
        assert scan.status == "completed"
        assert scan.tool_version == "TEST_ONLY-1"
        assert scan.result.conclusion == "not_tested"
        assert "no security conclusion" in scan.result.conclusion_basis
        assert scan.active_slot is None
    assert job_scope.adapter.build_calls == 1
    assert job_scope.adapter.parse_calls == 1


def test_queued_cancellation_prevents_launch_and_is_terminal(job_scope):
    with job_scope.app.app_context():
        scan = enqueue(job_scope)
        cancelled = jobs.request_cancellation(scan.id)
        assert cancelled.status == "cancelled"
        assert cancelled.cancel_requested_at and cancelled.finished_at
        assert cancelled.active_slot is None
        assert jobs.execute_scan(scan.id, scan.task_id) is False
        assert jobs.request_cancellation(scan.id).status == "cancelled"
    assert job_scope.adapter.build_calls == 0


@pytest.mark.parametrize("change", ["revoked", "target", "profile"])
def test_worker_revalidates_approval_target_and_profile_snapshots(job_scope, change):
    with job_scope.app.app_context():
        scan = enqueue(job_scope)
        if change == "revoked":
            job_scope.app.config["ALLOWED_TARGETS"] = []
        elif change == "target":
            target = db.session.get(Target, job_scope.target_id)
            target.ports = [18081]  # Still allowlisted, but differs from the queued snapshot.
            target.address = "127.0.0.2"
            job_scope.app.config["ALLOWED_TARGETS"].append(
                {"kind": "network", "address": "127.0.0.2", "ports": "18081"}
            )
            db.session.commit()
        else:
            job_scope.adapter.profile = replace(job_scope.adapter.profile, timeout_seconds=4)
        assert jobs.execute_scan(scan.id, scan.task_id) is True
        db.session.refresh(scan)
        assert scan.status == "failed"
        assert scan.active_slot is None
        assert scan.result.conclusion == "inconclusive"
    assert job_scope.adapter.build_calls == 0


@pytest.mark.parametrize("mode", ["raise", "error"])
def test_parser_failure_cannot_produce_a_clean_completed_scan(job_scope, mode):
    job_scope.adapter.parser_mode = mode
    with job_scope.app.app_context():
        scan = enqueue(job_scope)
        assert jobs.execute_scan(scan.id, scan.task_id) is True
        db.session.refresh(scan)
        assert scan.status == "failed"
        assert scan.result.conclusion == "inconclusive"
        assert scan.result.partial is True
        assert scan.result.process_exit_code == 0
        assert SECRET_CANARY not in scan.failure_reason + scan.redacted_log


def test_background_execution_persists_logs_and_http_cancel_stops_real_child(
    job_scope, authenticated_client, csrf_token, monkeypatch
):
    job_scope.adapter.code = (
        "import time; "
        "print('TEST_ONLY started <script>unsafe()</script>', flush=True); "
        f"print('{SECRET_CANARY}', flush=True); "
        "time.sleep(5); print('SHOULD_NOT_FINISH', flush=True)"
    )
    publisher = Mock()
    monkeypatch.setattr("toolkit.tasks.publish_scan", publisher)
    path = f"/assessments/{job_scope.assessment_id}/scans"
    request_data = {
        "target_id": str(job_scope.target_id),
        "profile_name": PROFILE_NAME,
        "request_key": str(uuid.uuid4()),
    }
    assert authenticated_client.post(path, data=request_data).status_code == 400
    request_data["csrf_token"] = csrf_token(authenticated_client.get("/"))
    submitted = authenticated_client.post(path, data=request_data)
    assert submitted.status_code == 202
    assert submitted.json["status"] == "queued"
    scan_id = submitted.json["id"]
    events_path = f"/scans/{scan_id}/events"
    assert job_scope.app.test_client().get(events_path).status_code == 302
    with job_scope.app.app_context():
        task_id = db.session.get(Scan, scan_id).task_id

    def execute_in_application_context():
        with job_scope.app.app_context():
            return jobs.execute_scan(scan_id, task_id)

    with ThreadPoolExecutor(max_workers=1) as executor:
        future = executor.submit(execute_in_application_context)
        try:
            deadline = time.monotonic() + 4
            while time.monotonic() < deadline:
                event = authenticated_client.get(events_path).json
                if event["log"] and "TEST_ONLY started" in event["log"]:
                    break
                time.sleep(0.02)
            else:
                pytest.fail("Expected a persisted log while the child is still running.")
            assert event["status"] == "running"
            assert event["log_cursor"] > 0
            assert SECRET_CANARY not in event["log"]
            # This is a responsive HTTP request while execution continues outside it.
            assert authenticated_client.get("/").status_code == 200
            current = authenticated_client.get(events_path).json
            unchanged = authenticated_client.get(
                f"{events_path}?after={current['log_cursor']}"
            ).json
            if unchanged["log_cursor"] == current["log_cursor"]:
                assert unchanged["log"] is None
            assert authenticated_client.get(f"{events_path}?after=invalid").status_code == 400
            page = authenticated_client.get(f"/scans/{scan_id}")
            assert b"&lt;script&gt;" in page.data
            assert b"<script>unsafe()</script>" not in page.data
            assert SECRET_CANARY.encode() not in page.data
            assert b"not a security scan" in page.data
            assert authenticated_client.post(f"/scans/{scan_id}/cancel").status_code == 400
            with job_scope.app.app_context():
                stored = db.session.get(Scan, scan_id)
                assert stored.cancel_requested_at is None
                child_pid, child_started = stored.child_pid, stored.child_started_at
            cancelled = authenticated_client.post(
                f"/scans/{scan_id}/cancel", data={"csrf_token": csrf_token(page)}
            )
            assert cancelled.status_code == 303
            assert future.result(timeout=8) is True
        finally:
            if not future.done():
                with job_scope.app.app_context():
                    jobs.request_cancellation(scan_id)
                future.result(timeout=8)
    with job_scope.app.app_context():
        scan = db.session.get(Scan, scan_id)
        assert scan.status == "cancelled"
        assert scan.active_slot is None
        assert scan.result.partial is True
        assert scan.result.conclusion == "inconclusive"
        assert "TEST_ONLY started" in scan.redacted_log
        assert "SHOULD_NOT_FINISH" not in scan.redacted_log
        assert SECRET_CANARY not in scan.redacted_log
        assert not jobs._alive(child_pid, child_started)
    publisher.assert_called_once()


def test_timeout_retains_partial_actual_child_output(job_scope):
    job_scope.adapter.profile = replace(job_scope.adapter.profile, timeout_seconds=1)
    job_scope.adapter.code = "import time; print('TEST_ONLY partial', flush=True); time.sleep(5)"
    with job_scope.app.app_context():
        scan = enqueue(job_scope)
        assert jobs.execute_scan(scan.id, scan.task_id) is True
        db.session.refresh(scan)
        assert scan.status == "timed_out"
        assert scan.active_slot is None
        assert scan.result.conclusion == "inconclusive"
        assert scan.result.partial is True
        assert "TEST_ONLY partial" in scan.redacted_log
        assert not jobs._alive(scan.child_pid, scan.child_started_at)


@pytest.mark.parametrize("stale", [False, True])
def test_recovery_preserves_recent_queue_and_interrupts_stale_delivery(
    job_scope, monkeypatch, stale
):
    terminate = Mock(return_value=True)
    monkeypatch.setattr("toolkit.runner.terminate_owned_process", terminate)
    with job_scope.app.app_context():
        scan = enqueue(job_scope)
        if stale:
            scan.queued_at = (datetime.now(UTC) - timedelta(minutes=5)).isoformat()
            db.session.commit()
        recovered = jobs.recover_interrupted()
        db.session.refresh(scan)
        if stale:
            assert recovered == [scan.id]
            assert scan.status == "interrupted"
            assert scan.active_slot is None
            assert scan.result.conclusion == "inconclusive"
            assert scan.result.partial is True
        else:
            assert recovered == []
            assert scan.status == "queued"
            assert scan.active_slot == 1
    terminate.assert_not_called()


def test_registered_worker_ready_recovers_only_the_matching_celery_application(job_scope):
    with job_scope.app.app_context():
        scan = enqueue(job_scope)
        scan.queued_at = (datetime.now(UTC) - timedelta(minutes=5)).isoformat()
        db.session.commit()
        scan_id = scan.id

    unrelated = Celery("TEST_ONLY_unrelated_worker", set_as_current=False)
    try:
        responses = worker_ready.send(sender=Mock(app=unrelated))
        assert all(not isinstance(response, BaseException) for _receiver, response in responses)
        with job_scope.app.app_context():
            scan = db.session.get(Scan, scan_id)
            assert scan.status == "queued"
            assert scan.active_slot == 1
            assert scan.finished_at is None and scan.result is None

        # Send outside a Flask context: the production registration from
        # init_celery must enter the owning application's context itself.
        responses = worker_ready.send(sender=Mock(app=job_scope.app.extensions["celery"]))
        assert all(not isinstance(response, BaseException) for _receiver, response in responses)
        with job_scope.app.app_context():
            scan = db.session.get(Scan, scan_id)
            assert scan.status == "interrupted"
            assert scan.active_slot is None and scan.finished_at
            assert scan.result.conclusion == "inconclusive"
            assert scan.result.partial is True
        assert job_scope.adapter.build_calls == 0
        assert job_scope.adapter.parse_calls == 0
    finally:
        unrelated.close()


@pytest.mark.parametrize("mode", ["live", "dead", "reused_pid", "cleanup_unconfirmed"])
def test_recovery_checks_worker_identity_and_requires_confirmed_cleanup(
    job_scope, monkeypatch, mode
):
    def process(pid):
        if mode in {"dead", "cleanup_unconfirmed"}:
            raise psutil.NoSuchProcess(pid)
        return SimpleNamespace(
            create_time=lambda: 100.0 if mode == "live" else 200.0,
            is_running=lambda: True,
        )

    terminate = Mock(return_value=mode != "cleanup_unconfirmed")
    monkeypatch.setattr(jobs.psutil, "Process", process)
    monkeypatch.setattr("toolkit.runner.terminate_owned_process", terminate)
    with job_scope.app.app_context():
        scan = enqueue(job_scope)
        scan.status = "running"
        scan.worker_pid = 12345
        scan.worker_started_at = 100.0
        scan.child_pid = 23456
        scan.child_started_at = 101.0
        scan.started_at = utcnow()
        scan.run_token = str(uuid.uuid4())
        scan.redacted_log = "TEST_ONLY previously captured partial evidence"
        db.session.commit()
        recovered = jobs.recover_interrupted()
        db.session.refresh(scan)
        if mode in {"dead", "reused_pid"}:
            assert recovered == [scan.id]
            assert scan.status == "interrupted"
            assert scan.active_slot is None
            assert scan.result.conclusion == "inconclusive"
            terminate.assert_called_once_with(23456, 101.0)
        else:
            assert recovered == []
            assert scan.status == "running"
            assert scan.active_slot == 1
            if mode == "live":
                terminate.assert_not_called()
            else:
                assert scan.cancel_requested_at
                terminate.assert_called_once_with(23456, 101.0)
        assert scan.redacted_log == "TEST_ONLY previously captured partial evidence"


def test_unconfirmed_process_cleanup_retains_active_slot_and_blocks_next_job(
    job_scope, monkeypatch
):
    from toolkit.runner import RunOutcome

    runner = Mock(
        return_value=RunOutcome(
            "failed", None, "TEST_ONLY partial output", True, "Cleanup uncertain", 23456, False
        )
    )
    monkeypatch.setattr("toolkit.runner.run_command", runner)
    with job_scope.app.app_context():
        scan = enqueue(job_scope)
        assert jobs.execute_scan(scan.id, scan.task_id) is False
        db.session.refresh(scan)
        assert scan.status == "running"
        assert scan.active_slot == 1
        assert scan.cancel_requested_at
        assert scan.finished_at is None
        with pytest.raises(jobs.BusyError):
            enqueue(job_scope, target_id=job_scope.second_target_id)
    runner.assert_called_once()


def test_dead_worker_redelivery_requires_cleanup_and_does_not_replay(job_scope, monkeypatch):
    terminate = Mock(side_effect=[False, True])
    monkeypatch.setattr("toolkit.runner.terminate_owned_process", terminate)
    monkeypatch.setattr(jobs, "_alive", lambda _pid, _started: False)
    with job_scope.app.app_context():
        scan = enqueue(job_scope)
        scan.status = "running"
        scan.run_token = str(uuid.uuid4())
        scan.worker_pid, scan.worker_started_at = 12345, 100.0
        scan.child_pid, scan.child_started_at = 23456, 101.0
        db.session.commit()
        assert jobs.execute_scan(scan.id, scan.task_id) is False
        db.session.refresh(scan)
        assert scan.status == "running"
        assert scan.active_slot == 1
        assert jobs.execute_scan(scan.id, scan.task_id) is False
        db.session.refresh(scan)
        assert scan.status == "interrupted"
        assert scan.active_slot is None
        assert scan.result.conclusion == "inconclusive"
        assert job_scope.adapter.build_calls == 0
        assert terminate.call_count == 2
        terminate.assert_called_with(23456, 101.0)


@pytest.mark.parametrize(
    "process_state", ["not_started", "launch_pending", "registered", "cleaned"]
)
def test_recovery_distinguishes_no_launch_from_unknown_launch(
    job_scope, monkeypatch, process_state
):
    monkeypatch.setattr(jobs, "_alive", lambda _pid, _born: False)
    terminate = Mock(return_value=True)
    monkeypatch.setattr("toolkit.runner.terminate_owned_process", terminate)
    with job_scope.app.app_context():
        scan = enqueue(job_scope)
        scan.status = "running"
        scan.run_token = str(uuid.uuid4())
        scan.worker_pid, scan.worker_started_at = 12345, 100.0
        scan.process_state = process_state
        db.session.commit()
        recovered = jobs.recover_interrupted()
        db.session.refresh(scan)
        if process_state in {"launch_pending", "registered"}:
            assert recovered == []
            assert scan.status == "running" and scan.active_slot == 1
            assert scan.finished_at is None and scan.result is None
            assert "ownership is unknown" in scan.failure_reason
            with pytest.raises(jobs.BusyError):
                enqueue(job_scope, target_id=job_scope.second_target_id)
            assert jobs.execute_scan(scan.id, scan.task_id) is False
            assert job_scope.adapter.build_calls == 0
        else:
            assert recovered == [scan.id]
            assert scan.status == "interrupted" and scan.active_slot is None
            assert scan.result.conclusion == "inconclusive"
        terminate.assert_not_called()


def test_launch_intent_is_durable_and_unexpected_runner_error_keeps_slot(job_scope, monkeypatch):
    def uncertain_runner(*args, **kwargs):
        # A separate connection proves intent was committed before the runner.
        with db.engine.connect() as connection:
            assert (
                connection.execute(db.select(Scan.process_state)).scalar_one() == "launch_pending"
            )
        raise RuntimeError("TEST_ONLY unexpected failure before cleanup confirmation")

    monkeypatch.setattr("toolkit.runner.run_command", uncertain_runner)
    with job_scope.app.app_context():
        scan = enqueue(job_scope)
        assert jobs.execute_scan(scan.id, scan.task_id) is False
        db.session.refresh(scan)
        assert scan.process_state == "launch_pending"
        assert scan.status == "running" and scan.active_slot == 1
        assert scan.result is None
        assert "cleanup is unconfirmed" in scan.failure_reason


def test_confirmed_cleanup_is_durable_before_parser_runs(job_scope, monkeypatch):
    original = job_scope.adapter.parse

    def parse_after_cleanup(*args, **kwargs):
        with db.engine.connect() as connection:
            row = connection.execute(db.select(Scan.process_state, Scan.child_pid)).one()
            assert row.process_state == "cleaned" and row.child_pid is None
        return original(*args, **kwargs)

    monkeypatch.setattr(job_scope.adapter, "parse", parse_after_cleanup)
    with job_scope.app.app_context():
        scan = enqueue(job_scope)
        assert jobs.execute_scan(scan.id, scan.task_id) is True
        assert scan.status == "completed"
