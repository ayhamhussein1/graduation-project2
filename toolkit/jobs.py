"""Durable job lifecycle. Broker delivery never supplies commands or target data."""

import os
import uuid
from dataclasses import asdict
from datetime import UTC, datetime, timedelta
from pathlib import Path

import psutil
from flask import current_app
from sqlalchemy.exc import IntegrityError

from toolkit.contracts import Conclusion, JobState, ParsedResult, accepts_profile_target
from toolkit.extensions import db
from toolkit.models import Finding, Scan, ScanResult, Target, utcnow
from toolkit.scope import authorize_target, normalize_target


class BusyError(ValueError):
    pass


class QueueUnavailable(ValueError):
    pass


def _adapter_for(profile_name):
    adapters = current_app.config.get("TOOL_ADAPTERS", {})
    if profile_name not in adapters:
        raise ValueError("This profile is not available; no tool integration is enabled yet.")
    return adapters[profile_name]


def enqueue_scan(assessment_id, target_id, profile_name, request_key, publisher=None):
    try:
        request_key = str(uuid.UUID(request_key))
    except (ValueError, TypeError, AttributeError) as exc:
        raise ValueError("A valid submission identifier is required.") from exc
    existing = db.session.scalar(db.select(Scan).where(Scan.idempotency_key == request_key))
    if existing:
        if (existing.assessment_id, existing.target_id, existing.profile_name) != (
            assessment_id,
            target_id,
            profile_name,
        ):
            raise ValueError("Submission identifier already belongs to a different request.")
        return existing
    adapter = _adapter_for(profile_name)
    profile = adapter.profile
    target = db.session.get(Target, target_id)
    if target is None or target.assessment_id != assessment_id:
        raise ValueError("Select a target from this assessment.")
    spec = normalize_target(target.kind, target.address, ",".join(map(str, target.ports)))
    authorize_target(spec, current_app.config["ALLOWED_TARGETS"])
    if not accepts_profile_target(adapter, spec):
        raise ValueError("The approved target is incompatible with the fixed profile.")
    scan = Scan(
        assessment_id=assessment_id,
        target_id=target_id,
        tool_name=adapter.name,
        profile_name=profile_name,
        target_snapshot=asdict(spec),
        profile_snapshot=asdict(profile),
        status="queued",
        task_id=str(uuid.uuid4()),
        idempotency_key=request_key,
        active_slot=1,
    )
    db.session.add(scan)
    try:
        db.session.commit()
    except IntegrityError as exc:
        db.session.rollback()
        existing = db.session.scalar(db.select(Scan).where(Scan.idempotency_key == request_key))
        if existing:
            if (existing.assessment_id, existing.target_id, existing.profile_name) == (
                assessment_id,
                target_id,
                profile_name,
            ):
                return existing
            raise ValueError("Submission identifier already used.") from exc
        raise BusyError(
            "Another job is active. Wait for it to stop before submitting a new one."
        ) from exc
    try:
        if publisher is None:
            from toolkit.tasks import publish_scan

            publisher = publish_scan
        publisher(scan.id, scan.task_id)
    except Exception:
        # Delivery may have succeeded before a connection error. A late copy can
        # only claim a queued row; do not rewrite a job already claimed/completed.
        changed = db.session.execute(
            db.update(Scan)
            .where(Scan.id == scan.id, Scan.status == "queued")
            .values(
                status="failed",
                active_slot=None,
                finished_at=utcnow(),
                failure_reason="Broker publication failed; this request cannot be executed.",
            )
        ).rowcount
        db.session.commit()
        if changed:
            raise QueueUnavailable(
                "The local task broker is unavailable. No scan was started."
            ) from None
    db.session.refresh(scan)
    return scan


def request_cancellation(scan_id):
    scan = db.session.get(Scan, scan_id)
    if scan is None:
        raise ValueError("Job does not exist.")
    now = utcnow()
    changed = db.session.execute(
        db.update(Scan)
        .where(Scan.id == scan_id, Scan.status == "queued")
        .values(
            status="cancelled",
            active_slot=None,
            cancel_requested_at=now,
            finished_at=now,
            failure_reason="Cancelled before execution.",
        )
    ).rowcount
    if not changed:
        db.session.execute(
            db.update(Scan)
            .where(Scan.id == scan_id, Scan.status == "running")
            .values(
                cancel_requested_at=now,
            )
        )
    db.session.commit()
    db.session.refresh(scan)
    return scan


def _alive(pid, created_at):
    if pid is None or created_at is None:
        return False
    try:
        process = psutil.Process(pid)
        return abs(process.create_time() - created_at) < 0.001 and process.is_running()
    except psutil.NoSuchProcess:
        return False
    except psutil.AccessDenied:
        # Uncertain ownership is not proof of death. Keep the active slot locked.
        return True


def recover_interrupted(only_scan_id=None):
    """Called at worker startup/explicit CLI; never steals a living worker's job."""
    from toolkit.runner import terminate_owned_process

    recovered = []
    cutoff = (datetime.now(UTC) - timedelta(minutes=2)).isoformat()
    query = db.select(Scan).where(Scan.status.in_(["queued", "running"]))
    if only_scan_id is not None:
        query = query.where(Scan.id == only_scan_id)
    scans = db.session.scalars(query).all()
    for scan in scans:
        previous = scan.status
        if previous == "queued" and scan.queued_at >= cutoff:
            continue
        if previous == "running" and _alive(scan.worker_pid, scan.worker_started_at):
            continue
        if (
            previous == "running"
            and not scan.child_pid
            and scan.process_state not in {"not_started", "cleaned"}
        ):
            scan.cancel_requested_at = utcnow()
            scan.failure_reason = (
                "Process launch ownership is unknown; active slot retained for manual recovery."
            )
            db.session.commit()
            continue
        if previous == "running" and scan.child_pid:
            if not terminate_owned_process(scan.child_pid, scan.child_started_at):
                scan.cancel_requested_at = utcnow()
                scan.failure_reason = (
                    "Recovery could not confirm process cleanup; active slot retained."
                )
                db.session.commit()
                continue
        changed = db.session.execute(
            db.update(Scan)
            .where(Scan.id == scan.id, Scan.status == previous, Scan.run_token == scan.run_token)
            .values(
                status="interrupted",
                active_slot=None,
                process_state="cleaned",
                child_pid=None,
                child_started_at=None,
                finished_at=utcnow(),
                failure_reason="Interrupted job recovered; no security conclusion is available.",
            )
        ).rowcount
        if changed:
            if scan.result is None:
                db.session.add(
                    ScanResult(
                        scan_id=scan.id,
                        conclusion="inconclusive",
                        partial=True,
                        conclusion_basis="Worker/delivery interrupted.",
                    )
                )
            recovered.append(scan.id)
        db.session.commit()
    return recovered


def execute_scan(scan_id, task_id):
    """Worker entry point, independently testable without claiming broker integration."""
    from toolkit.runner import run_command

    previous = db.session.get(Scan, scan_id)
    if previous and previous.status == "running" and previous.task_id == task_id:
        # A pool child can die without a new worker_ready signal. Redelivery
        # recovers dead ownership but cannot restart the historical execution.
        recover_interrupted(only_scan_id=scan_id)
    token = str(uuid.uuid4())
    claimed = db.session.execute(
        db.update(Scan)
        .where(Scan.id == scan_id, Scan.task_id == task_id, Scan.status == "queued")
        .values(
            status="running",
            started_at=utcnow(),
            heartbeat_at=utcnow(),
            run_token=token,
            worker_pid=os.getpid(),
            worker_started_at=psutil.Process().create_time(),
        )
    ).rowcount
    db.session.commit()
    if not claimed:
        return False
    scan = db.session.get(Scan, scan_id)

    def update_owned(**values):
        changed = db.session.execute(
            db.update(Scan)
            .where(Scan.id == scan_id, Scan.status == "running", Scan.run_token == token)
            .values(**values)
        ).rowcount
        db.session.commit()
        return changed

    def should_cancel():
        row = db.session.execute(
            db.select(Scan.status, Scan.run_token, Scan.cancel_requested_at).where(
                Scan.id == scan_id
            )
        ).one()
        update_owned(heartbeat_at=utcnow())
        return row.status != "running" or row.run_token != token or bool(row.cancel_requested_at)

    def output(snapshot):
        update_owned(redacted_log=snapshot, log_cursor=Scan.log_cursor + 1, heartbeat_at=utcnow())

    def started(pid, creation_time):
        if not update_owned(
            child_pid=pid,
            child_started_at=creation_time,
            process_state="registered",
            heartbeat_at=utcnow(),
        ):
            raise RuntimeError("Process ownership changed during launch.")

    parsed = None
    provenance = {}
    exit_code = None
    state = "failed"
    reason = "Tool preflight failed; verify approval and the installed fixed profile."
    partial = True
    try:
        adapter = _adapter_for(scan.profile_name)
        target = db.session.get(Target, scan.target_id)
        target_spec = normalize_target(
            target.kind, target.address, ",".join(map(str, target.ports))
        )
        authorize_target(target_spec, current_app.config["ALLOWED_TARGETS"])
        if not accepts_profile_target(adapter, target_spec):
            raise ValueError("The target is incompatible with the fixed execution profile.")
        # Immutable snapshots and current approval must both agree immediately before execution.
        snapshot = asdict(target_spec)
        snapshot["ports"] = list(snapshot["ports"])
        if snapshot != scan.target_snapshot or asdict(adapter.profile) != scan.profile_snapshot:
            raise ValueError("Scope/profile changed after queueing.")
        work_dir = Path(current_app.instance_path) / "runs" / str(scan.id)
        work_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
        spec = adapter.build_command(target_spec, adapter.profile, work_dir)
        if (
            spec.timeout_seconds > adapter.profile.timeout_seconds
            or spec.max_output_bytes > adapter.profile.max_output_bytes
        ):
            raise ValueError("Command exceeds approved profile limits.")
        scan.tool_version = adapter.version
        db.session.commit()
        # Commit intent BEFORE Popen. No child identity does not prove no child
        # exists when a worker dies between launch and the on_start callback.
        if not update_owned(process_state="launch_pending"):
            return False
        outcome = run_command(
            spec, work_dir, should_cancel=should_cancel, on_output=output, on_start=started
        )
        if not outcome.cleanup_confirmed:
            update_owned(
                cancel_requested_at=utcnow(),
                failure_reason="Process cleanup is unconfirmed; active slot retained for recovery.",
            )
            return False
        # Persist confirmed cleanup before parsing/finalizing. Recovery can then
        # distinguish a parser-time worker death from an owned child still alive.
        update_owned(child_pid=None, child_started_at=None, process_state="cleaned")
        state, reason, exit_code, partial = (
            outcome.state,
            outcome.reason,
            outcome.exit_code,
            outcome.partial,
        )
        if state == JobState.COMPLETED:
            try:
                payload = outcome.output.encode("utf-8")
                if spec.structured_output_name:
                    from toolkit.outputs import collect_structured

                    payload, provenance = collect_structured(spec, work_dir)
                parsed = adapter.parse(
                    payload,
                    source_id=f"scan:{scan.id}:redacted",
                    tool_version=scan.tool_version,
                )
                if parsed.parse_error or parsed.partial:
                    state, reason, partial = (
                        "failed",
                        "Parser rejected incomplete/invalid output.",
                        True,
                    )
            except Exception:
                state, reason, partial = (
                    "failed",
                    "Parser could not interpret the tool output.",
                    True,
                )
    except Exception:
        db.session.rollback()
        db.session.expire_all()
        current = db.session.get(Scan, scan_id)
        if current.process_state in {"launch_pending", "registered"}:
            update_owned(
                cancel_requested_at=utcnow(),
                failure_reason=(
                    "Execution cleanup is unconfirmed; active slot retained for recovery."
                ),
            )
            return False
        # Do not serialize exception text: it may contain tokens or internal paths.
        state, reason, partial = "failed", "Tool preflight or worker execution failed.", True
    if parsed is None or state != "completed":
        parsed = ParsedResult(
            Conclusion.INCONCLUSIVE,
            "Execution did not establish a security conclusion.",
            partial=partial,
        )
    final = db.session.execute(
        db.update(Scan)
        .where(Scan.id == scan_id, Scan.status == "running", Scan.run_token == token)
        .values(
            status=state,
            active_slot=None,
            failure_reason=reason,
            finished_at=utcnow(),
            heartbeat_at=utcnow(),
        )
    ).rowcount
    if final:
        result = ScanResult(
            scan_id=scan_id,
            conclusion=parsed.conclusion.value,
            conclusion_basis=parsed.explanation,
            partial=partial or parsed.partial,
            process_exit_code=exit_code,
            parser_version=getattr(adapter, "parser_version", None)
            if "adapter" in locals()
            else None,
            structured_output={
                "observations": [asdict(x) for x in parsed.observations],
                "findings": [asdict(x) for x in parsed.findings],
                "provenance": provenance,
            },
        )
        db.session.add(result)
        db.session.flush()
        for item in (*parsed.findings, *parsed.observations):
            db.session.add(
                Finding(
                    result_id=result.id,
                    title=item.title,
                    category=item.category,
                    location=item.location,
                    severity=item.severity,
                    severity_basis=item.severity_basis,
                    confidence=item.confidence,
                    evidence={"text": item.evidence},
                    recommendation=item.recommendation,
                    references=list(item.references),
                    source_id=item.source_id,
                    verification_status=item.verification_status,
                )
            )
    db.session.commit()
    return bool(final)
