"""Real SQLite migrations and relational integrity, using synthetic local records."""

from datetime import UTC, datetime
from pathlib import Path

import pytest
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from flask_migrate import downgrade, upgrade
from sqlalchemy import event, inspect, text
from sqlalchemy.exc import IntegrityError

from toolkit import create_app
from toolkit.extensions import db
from toolkit.models import (
    Account,
    Assessment,
    Finding,
    Report,
    ReportScan,
    Scan,
    ScanResult,
    Target,
    utcnow,
)

MIGRATIONS = str(Path(__file__).resolve().parents[1] / "migrations")


def application_for_database(tmp_path):
    return create_app(
        {
            "INSTANCE_PATH": str(tmp_path / "instance"),
            "TESTING": True,
            "SECRET_KEY": "database-test-key-" * 4,
            "SQLALCHEMY_DATABASE_URI": f"sqlite:///{(tmp_path / 'records.sqlite').as_posix()}",
        }
    )


@pytest.fixture
def database_app(tmp_path):
    app = application_for_database(tmp_path)
    with app.app_context():
        upgrade(directory=MIGRATIONS)
        yield app
        db.session.remove()
        db.engine.dispose()


def seed_scope(*, legacy=False):
    if legacy:
        # Older migrations intentionally lack current Account columns.
        account_id = db.session.execute(
            text(
                "INSERT INTO accounts (username, password_hash, created_at) "
                "VALUES ('synthetic-operator', 'synthetic-test-hash', :stamp) RETURNING id"
            ),
            {"stamp": utcnow()},
        ).scalar_one()
    else:
        account = Account(username="synthetic-operator", password_hash="synthetic-test-hash")
        db.session.add(account)
        db.session.flush()
        account_id = account.id
    first = Assessment(created_by_id=account_id, name="Synthetic assessment A")
    second = Assessment(created_by_id=account_id, name="Synthetic assessment B")
    db.session.add_all([first, second])
    db.session.flush()
    targets = [
        Target(
            assessment_id=assessment.id,
            label="Synthetic service, no scanning authorization",
            kind="network",
            address="127.0.0.1",
            ports=[18080],
        )
        for assessment in (first, second)
    ]
    db.session.add_all(targets)
    db.session.commit()
    return first, second, targets[0], targets[1]


def scan_for(target, **overrides):
    values = {
        "assessment_id": target.assessment_id,
        "target_id": target.id,
        "tool_name": "nmap",
        "profile_name": "nmap-connect",
        "target_snapshot": {"synthetic": True, "address": target.address, "ports": target.ports},
        "profile_snapshot": {"synthetic": True},
    }
    values.update(overrides)
    return Scan(**values)


def test_fresh_upgrade_schema_matches_models(database_app):
    revision = db.session.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
    assert revision == "0005"
    assert set(inspect(db.engine).get_table_names()) == {
        "alembic_version",
        "accounts",
        "assessments",
        "targets",
        "scans",
        "scan_results",
        "findings",
        "reports",
        "report_scans",
    }
    with db.engine.connect() as connection:
        context = MigrationContext.configure(
            connection, opts={"compare_type": True, "compare_server_default": True}
        )
        assert compare_metadata(context, db.metadata) == []
    assert db.session.scalar(db.select(db.func.count()).select_from(Account)) == 0


def test_upgrade_preserves_populated_0001_scope(tmp_path):
    app = application_for_database(tmp_path)
    stamp = "2026-01-02T03:04:05.123456+00:00"
    with app.app_context():
        upgrade(directory=MIGRATIONS, revision="0001")
        db.session.execute(
            text(
                "INSERT INTO accounts (id, username, password_hash, created_at) "
                "VALUES (1, :username, :password_hash, :stamp)"
            ),
            {
                "username": "synthetic-legacy",
                "password_hash": "preserve-this-test-hash",
                "stamp": stamp,
            },
        )
        db.session.execute(
            text(
                "INSERT INTO assessments "
                "(id, created_by_id, name, description, scope_description, created_at, updated_at) "
                "VALUES (1, 1, 'Existing assessment', 'Keep description', 'Keep scope', "
                ":stamp, :stamp)"
            ),
            {"stamp": stamp},
        )
        db.session.execute(
            text(
                "INSERT INTO targets "
                "(id, assessment_id, label, kind, address, ports, path, created_at) "
                "VALUES (1, 1, 'Existing target', 'network', '127.0.0.1', '[18080]', '', :stamp)"
            ),
            {"stamp": stamp},
        )
        db.session.commit()
        assert "scans" not in inspect(db.engine).get_table_names()
        upgrade(directory=MIGRATIONS, revision="head")
        account = db.session.get(Account, 1)
        assessment = db.session.get(Assessment, 1)
        target = db.session.get(Target, 1)
        assert (account.username, account.password_hash, account.created_at) == (
            "synthetic-legacy",
            "preserve-this-test-hash",
            stamp,
        )
        assert (account.failed_logins, account.locked_until) == (0, None)
        assert (assessment.description, assessment.scope_description, assessment.updated_at) == (
            "Keep description",
            "Keep scope",
            stamp,
        )
        assert (target.ports, target.path, target.created_at) == ([18080], "", stamp)
        scan = scan_for(target)
        db.session.add(scan)
        db.session.commit()
        assert scan.id is not None
        assert scan.assessment.id == assessment.id
        assert scan.target.id == target.id
        assert db.session.execute(text("PRAGMA foreign_key_check")).all() == []
        db.session.remove()
        db.engine.dispose()


def test_persisted_evidence_and_report_membership_survive_reopen(database_app, tmp_path):
    first, _, target, _ = seed_scope()
    scans = [scan_for(target, status="completed"), scan_for(target, status="cancelled")]
    db.session.add_all(scans)
    db.session.flush()
    result = ScanResult(
        scan_id=scans[0].id,
        conclusion="inconclusive",
        conclusion_basis="Synthetic evidence used only for database testing.",
        structured_output={"synthetic": True, "observations": ["test-only open service"]},
    )
    db.session.add(result)
    db.session.flush()
    finding = Finding(
        result_id=result.id,
        title="Synthetic observation",
        category="observation",
        location="127.0.0.1:18080",
        evidence={"synthetic": True, "text": "test-only evidence"},
        source_id="synthetic-source-1",
    )
    snapshot = {
        "synthetic": True,
        "scans": [{"id": scan.id, "status": scan.status} for scan in scans],
    }
    report = Report(assessment_id=first.id, format="html", snapshot=snapshot)
    db.session.add_all([finding, report])
    db.session.flush()
    db.session.add_all(
        ReportScan(report_id=report.id, scan_id=scan.id, assessment_id=first.id) for scan in scans
    )
    db.session.commit()
    report_id, scan_id, finding_id = report.id, scans[0].id, finding.id
    db.session.remove()
    db.engine.dispose()

    reopened = application_for_database(tmp_path)
    with reopened.app_context():
        stored_report = db.session.get(Report, report_id)
        stored_scan = db.session.get(Scan, scan_id)
        stored_finding = db.session.get(Finding, finding_id)
        assert stored_report.snapshot == snapshot
        assert {link.scan.status for link in stored_report.scan_links} == {"completed", "cancelled"}
        assert stored_scan.result.structured_output["synthetic"] is True
        assert stored_finding.result.scan.id == scan_id
        assert stored_finding.source_id == "synthetic-source-1"
        assert datetime.fromisoformat(stored_scan.queued_at).utcoffset().total_seconds() == 0
        assert stored_scan.queued_at.endswith("+00:00")
        db.session.remove()
        db.engine.dispose()


def test_new_connections_enable_foreign_keys(database_app):
    db.session.remove()
    db.engine.dispose()
    with db.engine.connect() as first_connection, db.engine.connect() as second_connection:
        assert first_connection.exec_driver_sql("PRAGMA foreign_keys").scalar_one() == 1
        assert second_connection.exec_driver_sql("PRAGMA foreign_keys").scalar_one() == 1


def test_scan_cannot_reference_target_from_another_assessment(database_app):
    first, _, _, second_target = seed_scope()
    db.session.add(scan_for(second_target, assessment_id=first.id))
    with pytest.raises(IntegrityError, match="FOREIGN KEY constraint failed"):
        db.session.commit()
    db.session.rollback()
    assert db.session.scalar(db.select(db.func.count()).select_from(Scan)) == 0


@pytest.mark.parametrize("membership_assessment", ["report", "scan"])
def test_report_cannot_include_another_assessments_scan(database_app, membership_assessment):
    first, second, _, second_target = seed_scope()
    scan = scan_for(second_target)
    report = Report(assessment_id=first.id, format="html", snapshot={"synthetic": True})
    db.session.add_all([scan, report])
    db.session.commit()
    assessment_id = first.id if membership_assessment == "report" else second.id
    db.session.add(ReportScan(report_id=report.id, scan_id=scan.id, assessment_id=assessment_id))
    with pytest.raises(IntegrityError, match="FOREIGN KEY constraint failed"):
        db.session.commit()
    db.session.rollback()


def test_duplicate_report_membership_and_scan_result_rejected(database_app):
    first, _, target, _ = seed_scope()
    scan = scan_for(target)
    report = Report(assessment_id=first.id, format="html", snapshot={"synthetic": True})
    db.session.add_all([scan, report])
    db.session.commit()
    membership = {"report_id": report.id, "scan_id": scan.id, "assessment_id": first.id}
    db.session.add(ReportScan(**membership))
    db.session.add(ScanResult(scan_id=scan.id))
    db.session.commit()
    scan_id = scan.id
    db.session.add(ReportScan(**membership))
    with pytest.raises(IntegrityError, match="UNIQUE constraint failed"):
        db.session.commit()
    db.session.rollback()
    db.session.add(ScanResult(scan_id=scan_id))
    with pytest.raises(IntegrityError, match="UNIQUE constraint failed"):
        db.session.commit()
    db.session.rollback()


@pytest.mark.parametrize("status", ["done", "clean", "RUNNING", ""])
def test_invalid_execution_states_rejected_by_database(database_app, status):
    _, _, target, _ = seed_scope()
    db.session.add(scan_for(target, status=status))
    with pytest.raises(IntegrityError, match="CHECK constraint failed"):
        db.session.commit()
    db.session.rollback()


@pytest.mark.parametrize(
    "conclusion,partial", [("safe", False), ("NOT_DETECTED", False), ("not_detected", True)]
)
def test_invalid_result_claims_rejected_by_database(database_app, conclusion, partial):
    _, _, target, _ = seed_scope()
    scan = scan_for(target)
    db.session.add(scan)
    db.session.commit()
    db.session.add(ScanResult(scan_id=scan.id, conclusion=conclusion, partial=partial))
    with pytest.raises(IntegrityError, match="CHECK constraint failed"):
        db.session.commit()
    db.session.rollback()


def test_linked_scan_cannot_be_deleted_behind_report(database_app):
    first, _, target, _ = seed_scope()
    scan = scan_for(target)
    report = Report(assessment_id=first.id, format="html", snapshot={"synthetic": True})
    db.session.add_all([scan, report])
    db.session.commit()
    db.session.add(ReportScan(report_id=report.id, scan_id=scan.id, assessment_id=first.id))
    db.session.commit()
    with pytest.raises(IntegrityError, match="FOREIGN KEY constraint failed"):
        db.session.execute(db.delete(Scan).where(Scan.id == scan.id))
        db.session.commit()
    db.session.rollback()


def test_utc_timestamp_is_explicit_and_consistent():
    stamp = utcnow()
    parsed = datetime.fromisoformat(stamp)
    assert stamp.endswith("+00:00")
    assert parsed.tzinfo == UTC
    assert abs((datetime.now(UTC) - parsed).total_seconds()) < 5


def seed_0002_execution_records():
    """Old-schema records intentionally use SQL, never current-model defaults."""
    first, _, target, _ = seed_scope(legacy=True)
    stamp = "2026-02-03T04:05:06.123456+00:00"
    for index, status in enumerate(
        ["queued", "running", "completed", "failed", "cancelled", "timed_out", "interrupted"],
        start=1,
    ):
        db.session.execute(
            text(
                "INSERT INTO scans "
                "(id, assessment_id, target_id, tool_name, profile_name, target_snapshot, "
                "profile_snapshot, status, queued_at, finished_at, failure_reason, redacted_log) "
                "VALUES (:id, :assessment_id, :target_id, 'nmap', 'nmap-connect', "
                "'{\"synthetic\": true}', '{\"synthetic\": true}', :status, :stamp, "
                ":finished_at, :reason, :log)"
            ),
            {
                "id": index,
                "assessment_id": first.id,
                "target_id": target.id,
                "status": status,
                "stamp": stamp,
                "finished_at": stamp if index > 2 else None,
                "reason": f"Synthetic existing reason {index}",
                "log": f"Synthetic existing log {index}",
            },
        )
    result = ScanResult(
        scan_id=3,
        conclusion="inconclusive",
        structured_output={"synthetic": True, "retained": "legacy output"},
    )
    report = Report(assessment_id=first.id, format="html", snapshot={"synthetic": True, "scan": 3})
    db.session.add_all([result, report])
    db.session.flush()
    db.session.add(ReportScan(report_id=report.id, scan_id=3, assessment_id=first.id))
    db.session.commit()
    return stamp


def test_upgrade_0002_preserves_evidence_and_interrupts_unowned_jobs(tmp_path):
    app = application_for_database(tmp_path)
    with app.app_context():
        upgrade(directory=MIGRATIONS, revision="0002")
        original_stamp = seed_0002_execution_records()
        upgrade(directory=MIGRATIONS)
        scans = db.session.scalars(db.select(Scan).order_by(Scan.id)).all()
        assert len(scans) == 7
        for scan in scans[:2]:
            assert scan.status == "interrupted"
            assert scan.failure_reason == (
                "Interrupted during job-control upgrade; no worker ownership existed."
            )
            assert datetime.fromisoformat(scan.finished_at).tzinfo == UTC
            assert scan.finished_at != original_stamp
        for index, scan in enumerate(scans[2:], start=3):
            assert (
                scan.status
                == ["completed", "failed", "cancelled", "timed_out", "interrupted"][index - 3]
            )
            assert scan.finished_at == original_stamp
            assert scan.failure_reason == f"Synthetic existing reason {index}"
        for scan in scans:
            assert scan.active_slot is None
            assert scan.run_token is None
            assert scan.worker_pid is None
            assert scan.child_pid is None
            assert scan.log_cursor == 0
            assert scan.redacted_log == f"Synthetic existing log {scan.id}"
            assert scan.target_snapshot == {"synthetic": True}
        assert scans[2].result.structured_output == {"synthetic": True, "retained": "legacy output"}
        assert scans[2].report_links[0].report.snapshot == {"synthetic": True, "scan": 3}
        assert db.session.execute(text("PRAGMA foreign_keys")).scalar_one() == 1
        assert db.session.execute(text("PRAGMA foreign_key_check")).all() == []
        db.session.remove()
        db.engine.dispose()


def test_failed_job_control_upgrade_rolls_back_schema_and_state(tmp_path):
    app = application_for_database(tmp_path)
    with app.app_context():
        upgrade(directory=MIGRATIONS, revision="0002")
        seed_0002_execution_records()

        def fail_last_index(_connection, _cursor, statement, _parameters, _context, _executemany):
            if "CREATE UNIQUE INDEX uq_scans_idempotency_key" in statement:
                raise RuntimeError("Synthetic migration fault after adding columns")

        event.listen(db.engine, "before_cursor_execute", fail_last_index)
        try:
            # Flask-Migrate's public API converts migration RuntimeError to exit 1.
            with pytest.raises(SystemExit) as failure:
                upgrade(directory=MIGRATIONS)
            assert failure.value.code == 1
        finally:
            event.remove(db.engine, "before_cursor_execute", fail_last_index)
        db.session.rollback()
        columns = {column["name"] for column in inspect(db.engine).get_columns("scans")}
        assert "active_slot" not in columns
        assert "run_token" not in columns
        assert db.session.execute(text("SELECT version_num FROM alembic_version")).scalar_one() == (
            "0002"
        )
        assert db.session.execute(text("SELECT status FROM scans WHERE id = 1")).scalar_one() == (
            "queued"
        )
        assert db.session.execute(text("SELECT status FROM scans WHERE id = 2")).scalar_one() == (
            "running"
        )
        assert db.session.execute(text("SELECT count(*) FROM report_scans")).scalar_one() == 1
        assert db.session.execute(text("PRAGMA foreign_keys")).scalar_one() == 1
        assert db.session.execute(text("PRAGMA foreign_key_check")).all() == []
        db.session.remove()
        db.engine.dispose()


def test_only_one_active_scan_across_assessments(database_app):
    _, _, first_target, second_target = seed_scope()
    active_scan = scan_for(first_target)
    db.session.add(active_scan)
    db.session.commit()
    assert (active_scan.status, active_scan.active_slot) == ("queued", 1)
    db.session.add(scan_for(second_target, status="running"))
    with pytest.raises(IntegrityError, match="UNIQUE constraint failed: scans.active_slot"):
        db.session.commit()
    db.session.rollback()
    active_scan.status = "cancelled"
    active_scan.active_slot = None
    active_scan.finished_at = utcnow()
    db.session.commit()
    replacement = scan_for(second_target)
    db.session.add(replacement)
    db.session.commit()
    assert replacement.active_slot == 1


@pytest.mark.parametrize(
    "status,slot",
    [("queued", None), ("running", None), ("queued", 2), ("completed", 1), ("cancelled", 0)],
)
def test_invalid_active_slot_combinations_rejected(database_app, status, slot):
    _, _, target, _ = seed_scope()
    scan = scan_for(target, status="completed")
    db.session.add(scan)
    db.session.commit()
    assert scan.active_slot is None
    with pytest.raises(IntegrityError, match="CHECK constraint failed: ck_scans_active_slot"):
        db.session.execute(
            text("UPDATE scans SET status = :status, active_slot = :slot WHERE id = :id"),
            {"status": status, "slot": slot, "id": scan.id},
        )
        db.session.commit()
    db.session.rollback()


def test_idempotency_key_is_unique_for_terminal_jobs_too(database_app):
    _, _, target, _ = seed_scope()
    key = "a" * 64
    db.session.add(scan_for(target, status="completed", idempotency_key=key))
    db.session.commit()
    db.session.add(scan_for(target, status="cancelled", idempotency_key=key))
    with pytest.raises(IntegrityError, match="UNIQUE constraint failed: scans.idempotency_key"):
        db.session.commit()
    db.session.rollback()
    db.session.add(scan_for(target, status="completed", idempotency_key="b" * 64))
    db.session.commit()


def test_job_control_downgrade_preserves_terminal_history_and_can_upgrade_again(tmp_path):
    app = application_for_database(tmp_path)
    with app.app_context():
        upgrade(directory=MIGRATIONS, revision="0002")
        seed_0002_execution_records()
        upgrade(directory=MIGRATIONS)
        downgrade(directory=MIGRATIONS, revision="0002")
        assert "active_slot" not in {
            column["name"] for column in inspect(db.engine).get_columns("scans")
        }
        assert db.session.execute(text("SELECT count(*) FROM scans")).scalar_one() == 7
        assert db.session.execute(text("SELECT count(*) FROM report_scans")).scalar_one() == 1
        assert db.session.execute(text("PRAGMA foreign_key_check")).all() == []
        upgrade(directory=MIGRATIONS)
        assert db.session.get(Scan, 3).result.structured_output["retained"] == "legacy output"
        assert db.session.get(Scan, 3).report_links[0].report.snapshot["synthetic"] is True
        db.session.remove()
        db.engine.dispose()


def test_job_control_downgrade_refuses_active_work(database_app):
    _, _, target, _ = seed_scope()
    db.session.add(scan_for(target))
    db.session.commit()
    with pytest.raises(SystemExit) as failure:
        downgrade(directory=MIGRATIONS, revision="0002")
    assert failure.value.code == 1
    revision = db.session.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
    assert revision == "0005"
    assert db.session.scalars(db.select(Scan)).one().active_slot == 1


@pytest.mark.parametrize(
    "status,child_pid,expected",
    [
        ("queued", None, "not_started"),
        ("running", None, "launch_pending"),
        ("running", 23456, "registered"),
        ("completed", None, "cleaned"),
    ],
)
def test_process_state_upgrade_preserves_records_and_marks_unknown_launch_conservatively(
    tmp_path, status, child_pid, expected
):
    app = application_for_database(tmp_path)
    with app.app_context():
        upgrade(directory=MIGRATIONS, revision="0002")
        seed_0002_execution_records()
        upgrade(directory=MIGRATIONS, revision="0003")
        db.session.execute(
            text(
                "UPDATE scans SET status = :status, active_slot = :slot, "
                "child_pid = :child_pid, child_started_at = :born WHERE id = 1"
            ),
            {
                "status": status,
                "slot": 1 if status in {"queued", "running"} else None,
                "child_pid": child_pid,
                "born": 100.0 if child_pid is not None else None,
            },
        )
        db.session.commit()
        original = [
            dict(row)
            for row in db.session.execute(text("SELECT * FROM scans ORDER BY id")).mappings()
        ]
        upgrade(directory=MIGRATIONS)
        upgraded = [
            dict(row)
            for row in db.session.execute(text("SELECT * FROM scans ORDER BY id")).mappings()
        ]
        for row in upgraded:
            assert row.pop("process_state") == (expected if row["id"] == 1 else "cleaned")
        assert upgraded == original
        assert db.session.get(Scan, 3).result.structured_output["retained"] == "legacy output"
        assert db.session.get(Scan, 3).report_links[0].report.snapshot == {
            "synthetic": True,
            "scan": 3,
        }
        assert db.session.execute(text("PRAGMA foreign_key_check")).all() == []
        db.session.remove()
        db.engine.dispose()


@pytest.mark.parametrize("invalid", ["unknown", None])
def test_process_state_default_and_invalid_values_enforced(database_app, invalid):
    _, _, target, _ = seed_scope()
    scan = scan_for(target)
    db.session.add(scan)
    db.session.commit()
    assert scan.process_state == "not_started"
    expected = "NOT NULL constraint failed" if invalid is None else "ck_scans_process_state"
    with pytest.raises(IntegrityError, match=expected):
        db.session.execute(
            text("UPDATE scans SET process_state = :state WHERE id = :id"),
            {"state": invalid, "id": scan.id},
        )
        db.session.commit()
    db.session.rollback()
    assert db.session.get(Scan, scan.id).process_state == "not_started"


def test_failed_process_state_upgrade_rolls_back_added_column(tmp_path):
    app = application_for_database(tmp_path)
    with app.app_context():
        upgrade(directory=MIGRATIONS, revision="0002")
        seed_0002_execution_records()
        upgrade(directory=MIGRATIONS, revision="0003")
        original = [
            dict(row)
            for row in db.session.execute(text("SELECT * FROM scans ORDER BY id")).mappings()
        ]

        def reject_backfill(_connection, _cursor, statement, _parameters, _context, _executemany):
            if "UPDATE scans SET process_state = CASE" in statement:
                raise RuntimeError("Synthetic migration failure after process-state column DDL")

        event.listen(db.engine, "before_cursor_execute", reject_backfill)
        try:
            with pytest.raises(SystemExit) as failure:
                upgrade(directory=MIGRATIONS)
            assert failure.value.code == 1
        finally:
            event.remove(db.engine, "before_cursor_execute", reject_backfill)
        db.session.rollback()
        assert "process_state" not in {
            column["name"] for column in inspect(db.engine).get_columns("scans")
        }
        assert db.session.execute(text("SELECT version_num FROM alembic_version")).scalar_one() == (
            "0003"
        )
        current = [
            dict(row)
            for row in db.session.execute(text("SELECT * FROM scans ORDER BY id")).mappings()
        ]
        assert current == original
        assert db.session.execute(text("PRAGMA foreign_key_check")).all() == []
        db.session.remove()
        db.engine.dispose()
