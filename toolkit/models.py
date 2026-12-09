"""Durable local records. Execution and security conclusions remain separate."""

from datetime import UTC, datetime

from toolkit.extensions import db


def utcnow() -> str:
    """Return one explicit UTC representation, retained unchanged by SQLite."""
    return datetime.now(UTC).isoformat(timespec="microseconds")


def default_active_slot(context):
    """Only queued/running inserts reserve the single durable execution slot."""
    status = context.get_current_parameters().get("status") or "queued"
    return 1 if status in {"queued", "running"} else None


class Account(db.Model):
    __tablename__ = "accounts"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), nullable=False, unique=True)
    password_hash = db.Column(db.Text, nullable=False)
    failed_logins = db.Column(db.Integer, nullable=False, default=0, server_default="0")
    locked_until = db.Column(db.String(40))
    session_version = db.Column(
        db.Integer,
        db.CheckConstraint("session_version >= 0", name="session_version"),
        nullable=False,
        default=0,
        server_default="0",
    )
    created_at = db.Column(db.String(40), nullable=False, default=utcnow)

    assessments = db.relationship("Assessment", back_populates="creator")


class Assessment(db.Model):
    __tablename__ = "assessments"

    id = db.Column(db.Integer, primary_key=True)
    created_by_id = db.Column(db.Integer, db.ForeignKey("accounts.id"), nullable=False)
    name = db.Column(db.String(120), nullable=False)
    description = db.Column(db.Text, nullable=False, default="", server_default=db.text("''"))
    scope_description = db.Column(db.Text, nullable=False, default="", server_default=db.text("''"))
    created_at = db.Column(db.String(40), nullable=False, default=utcnow)
    updated_at = db.Column(db.String(40), nullable=False, default=utcnow, onupdate=utcnow)

    creator = db.relationship("Account", back_populates="assessments")
    targets = db.relationship("Target", back_populates="assessment")
    scans = db.relationship("Scan", back_populates="assessment")
    reports = db.relationship("Report", back_populates="assessment")

    __table_args__ = (db.Index("ix_assessments_created_at", "created_at"),)


class Target(db.Model):
    __tablename__ = "targets"

    id = db.Column(db.Integer, primary_key=True)
    assessment_id = db.Column(db.Integer, db.ForeignKey("assessments.id"), nullable=False)
    label = db.Column(db.String(120), nullable=False)
    kind = db.Column(db.String(20), nullable=False)
    address = db.Column(db.String(300), nullable=False)
    ports = db.Column(db.JSON, nullable=False)
    path = db.Column(db.String(300), nullable=False, default="", server_default=db.text("''"))
    created_at = db.Column(db.String(40), nullable=False, default=utcnow)

    assessment = db.relationship("Assessment", back_populates="targets")
    scans = db.relationship("Scan", back_populates="target", foreign_keys="Scan.target_id")

    __table_args__ = (
        db.UniqueConstraint("id", "assessment_id", name="uq_targets_id_assessment_id"),
        db.UniqueConstraint(
            "assessment_id", "kind", "address", "ports", "path", name="uq_targets_scope"
        ),
        db.CheckConstraint("kind IN ('network', 'web', 'ssh')", name="kind"),
        db.Index("ix_targets_assessment_id", "assessment_id"),
    )


class Scan(db.Model):
    __tablename__ = "scans"

    id = db.Column(db.Integer, primary_key=True)
    assessment_id = db.Column(db.Integer, db.ForeignKey("assessments.id"), nullable=False)
    target_id = db.Column(db.Integer, nullable=False)
    tool_name = db.Column(db.String(40), nullable=False)
    tool_version = db.Column(db.String(120))
    profile_name = db.Column(db.String(80), nullable=False)
    target_snapshot = db.Column(db.JSON, nullable=False, default=dict)
    profile_snapshot = db.Column(db.JSON, nullable=False, default=dict)
    status = db.Column(db.String(20), nullable=False, default="queued", server_default="queued")
    task_id = db.Column(db.String(100), unique=True)
    active_slot = db.Column(
        db.Integer,
        db.CheckConstraint(
            "((status IN ('queued', 'running') AND active_slot IS NOT NULL AND active_slot = 1) "
            "OR (status NOT IN ('queued', 'running') AND active_slot IS NULL))",
            name="active_slot",
        ),
        default=default_active_slot,
    )
    idempotency_key = db.Column(db.String(64))
    run_token = db.Column(db.String(64))
    worker_pid = db.Column(db.Integer)
    worker_started_at = db.Column(db.Float)
    child_pid = db.Column(db.Integer)
    child_started_at = db.Column(db.Float)
    process_state = db.Column(
        db.String(20),
        db.CheckConstraint(
            "process_state IN ('not_started', 'launch_pending', 'registered', 'cleaned')",
            name="process_state",
        ),
        nullable=False,
        default="not_started",
        server_default="not_started",
    )
    heartbeat_at = db.Column(db.String(40))
    log_cursor = db.Column(db.Integer, nullable=False, default=0, server_default="0")
    queued_at = db.Column(db.String(40), nullable=False, default=utcnow)
    started_at = db.Column(db.String(40))
    finished_at = db.Column(db.String(40))
    cancel_requested_at = db.Column(db.String(40))
    failure_reason = db.Column(db.Text)
    redacted_log = db.Column(db.Text, nullable=False, default="", server_default=db.text("''"))

    assessment = db.relationship("Assessment", back_populates="scans")
    target = db.relationship("Target", back_populates="scans", foreign_keys=[target_id])
    result = db.relationship("ScanResult", back_populates="scan", uselist=False)
    report_links = db.relationship(
        "ReportScan", back_populates="scan", foreign_keys="ReportScan.scan_id"
    )

    __table_args__ = (
        db.ForeignKeyConstraint(
            ["target_id", "assessment_id"],
            ["targets.id", "targets.assessment_id"],
            name="fk_scans_target_assessment",
        ),
        db.UniqueConstraint("id", "assessment_id", name="uq_scans_id_assessment_id"),
        db.CheckConstraint(
            "status IN ('queued', 'running', 'completed', 'failed', "
            "'cancelled', 'timed_out', 'interrupted')",
            name="status",
        ),
        db.Index("ix_scans_assessment_queued_at", "assessment_id", "queued_at"),
        db.Index("ix_scans_status", "status"),
        db.Index("uq_scans_active_slot", "active_slot", unique=True),
        db.Index("uq_scans_idempotency_key", "idempotency_key", unique=True),
    )


class ScanResult(db.Model):
    __tablename__ = "scan_results"

    id = db.Column(db.Integer, primary_key=True)
    scan_id = db.Column(db.Integer, db.ForeignKey("scans.id"), nullable=False, unique=True)
    conclusion = db.Column(
        db.String(20), nullable=False, default="not_tested", server_default="not_tested"
    )
    parser_version = db.Column(db.String(80))
    structured_output = db.Column(db.JSON, nullable=False, default=dict)
    redacted_output_key = db.Column(db.String(120))
    process_exit_code = db.Column(db.Integer)
    partial = db.Column(db.Boolean, nullable=False, default=False, server_default=db.false())
    conclusion_basis = db.Column(db.Text, nullable=False, default="", server_default=db.text("''"))
    created_at = db.Column(db.String(40), nullable=False, default=utcnow)

    scan = db.relationship("Scan", back_populates="result")
    findings = db.relationship("Finding", back_populates="result")

    __table_args__ = (
        db.CheckConstraint(
            "conclusion IN ('detected', 'not_detected', 'inconclusive', 'not_tested')",
            name="conclusion",
        ),
        db.CheckConstraint("NOT (partial = 1 AND conclusion = 'not_detected')", name="partial"),
    )


class Finding(db.Model):
    __tablename__ = "findings"

    id = db.Column(db.Integer, primary_key=True)
    result_id = db.Column(db.Integer, db.ForeignKey("scan_results.id"), nullable=False)
    title = db.Column(db.String(300), nullable=False)
    category = db.Column(db.String(80), nullable=False)
    location = db.Column(db.String(500), nullable=False)
    severity = db.Column(db.String(30), nullable=False, default="Unknown", server_default="Unknown")
    severity_basis = db.Column(
        db.Text, nullable=False, default="Not assessed", server_default="Not assessed"
    )
    confidence = db.Column(
        db.String(30), nullable=False, default="Unknown", server_default="Unknown"
    )
    evidence = db.Column(db.JSON, nullable=False)
    recommendation = db.Column(db.Text, nullable=False, default="", server_default=db.text("''"))
    references = db.Column(db.JSON, nullable=False, default=list)
    verification_status = db.Column(
        db.String(40), nullable=False, default="unverified", server_default="unverified"
    )
    source_id = db.Column(db.String(200), nullable=False)
    source_identifiers = db.Column(db.JSON, nullable=False, default=list)
    created_at = db.Column(db.String(40), nullable=False, default=utcnow)

    result = db.relationship("ScanResult", back_populates="findings")

    __table_args__ = (
        db.CheckConstraint("length(trim(source_id)) > 0", name="source_identity"),
        db.Index("ix_findings_result_id", "result_id"),
    )


class Report(db.Model):
    __tablename__ = "reports"

    id = db.Column(db.Integer, primary_key=True)
    assessment_id = db.Column(db.Integer, db.ForeignKey("assessments.id"), nullable=False)
    format = db.Column(db.String(10), nullable=False)
    snapshot_version = db.Column(db.Integer, nullable=False, default=1, server_default="1")
    snapshot = db.Column(db.JSON, nullable=False)
    file_key = db.Column(db.String(120))
    content_sha256 = db.Column(db.String(64))
    created_at = db.Column(db.String(40), nullable=False, default=utcnow)

    assessment = db.relationship("Assessment", back_populates="reports")
    scan_links = db.relationship(
        "ReportScan", back_populates="report", foreign_keys="ReportScan.report_id"
    )

    __table_args__ = (
        db.UniqueConstraint("id", "assessment_id", name="uq_reports_id_assessment_id"),
        db.CheckConstraint("format IN ('html', 'pdf')", name="format"),
        db.CheckConstraint("snapshot_version > 0", name="snapshot_version"),
        db.Index("ix_reports_assessment_created_at", "assessment_id", "created_at"),
    )


class ReportScan(db.Model):
    __tablename__ = "report_scans"

    report_id = db.Column(db.Integer, primary_key=True)
    scan_id = db.Column(db.Integer, primary_key=True)
    assessment_id = db.Column(db.Integer, nullable=False)

    report = db.relationship("Report", back_populates="scan_links", foreign_keys=[report_id])
    scan = db.relationship("Scan", back_populates="report_links", foreign_keys=[scan_id])

    __table_args__ = (
        db.ForeignKeyConstraint(
            ["report_id", "assessment_id"],
            ["reports.id", "reports.assessment_id"],
            name="fk_report_scans_report_assessment",
        ),
        db.ForeignKeyConstraint(
            ["scan_id", "assessment_id"],
            ["scans.id", "scans.assessment_id"],
            name="fk_report_scans_scan_assessment",
        ),
        db.Index("ix_report_scans_scan_id", "scan_id"),
    )
