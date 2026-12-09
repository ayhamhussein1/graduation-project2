"""Durable execution, evidence and multi-scan reports.

Revision ID: 0002
Revises: 0001
"""

import sqlalchemy as sa
from alembic import op

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "scans",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("assessment_id", sa.Integer(), nullable=False),
        sa.Column("target_id", sa.Integer(), nullable=False),
        sa.Column("tool_name", sa.String(40), nullable=False),
        sa.Column("tool_version", sa.String(120), nullable=True),
        sa.Column("profile_name", sa.String(80), nullable=False),
        sa.Column("target_snapshot", sa.JSON(), nullable=False),
        sa.Column("profile_snapshot", sa.JSON(), nullable=False),
        sa.Column("status", sa.String(20), server_default="queued", nullable=False),
        sa.Column("task_id", sa.String(100), nullable=True),
        sa.Column("queued_at", sa.String(40), nullable=False),
        sa.Column("started_at", sa.String(40), nullable=True),
        sa.Column("finished_at", sa.String(40), nullable=True),
        sa.Column("cancel_requested_at", sa.String(40), nullable=True),
        sa.Column("failure_reason", sa.Text(), nullable=True),
        sa.Column("redacted_log", sa.Text(), server_default=sa.text("''"), nullable=False),
        sa.CheckConstraint(
            "status IN ('queued', 'running', 'completed', 'failed', "
            "'cancelled', 'timed_out', 'interrupted')",
            name=op.f("ck_scans_status"),
        ),
        sa.ForeignKeyConstraint(
            ["assessment_id"], ["assessments.id"], name="fk_scans_assessment_id_assessments"
        ),
        sa.ForeignKeyConstraint(
            ["target_id", "assessment_id"],
            ["targets.id", "targets.assessment_id"],
            name="fk_scans_target_assessment",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_scans"),
        sa.UniqueConstraint("id", "assessment_id", name="uq_scans_id_assessment_id"),
        sa.UniqueConstraint("task_id", name="uq_scans_task_id"),
    )
    op.create_index("ix_scans_assessment_queued_at", "scans", ["assessment_id", "queued_at"])
    op.create_index("ix_scans_status", "scans", ["status"])
    op.create_table(
        "scan_results",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("scan_id", sa.Integer(), nullable=False),
        sa.Column("conclusion", sa.String(20), server_default="not_tested", nullable=False),
        sa.Column("parser_version", sa.String(80), nullable=True),
        sa.Column("structured_output", sa.JSON(), nullable=False),
        sa.Column("redacted_output_key", sa.String(120), nullable=True),
        sa.Column("process_exit_code", sa.Integer(), nullable=True),
        sa.Column("partial", sa.Boolean(), server_default=sa.false(), nullable=False),
        sa.Column("conclusion_basis", sa.Text(), server_default=sa.text("''"), nullable=False),
        sa.Column("created_at", sa.String(40), nullable=False),
        sa.CheckConstraint(
            "conclusion IN ('detected', 'not_detected', 'inconclusive', 'not_tested')",
            name=op.f("ck_scan_results_conclusion"),
        ),
        sa.CheckConstraint(
            "NOT (partial = 1 AND conclusion = 'not_detected')",
            name=op.f("ck_scan_results_partial"),
        ),
        sa.ForeignKeyConstraint(["scan_id"], ["scans.id"], name="fk_scan_results_scan_id_scans"),
        sa.PrimaryKeyConstraint("id", name="pk_scan_results"),
        sa.UniqueConstraint("scan_id", name="uq_scan_results_scan_id"),
    )
    op.create_table(
        "findings",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("result_id", sa.Integer(), nullable=False),
        sa.Column("title", sa.String(300), nullable=False),
        sa.Column("category", sa.String(80), nullable=False),
        sa.Column("location", sa.String(500), nullable=False),
        sa.Column("severity", sa.String(30), server_default="Unknown", nullable=False),
        sa.Column("severity_basis", sa.Text(), server_default="Not assessed", nullable=False),
        sa.Column("confidence", sa.String(30), server_default="Unknown", nullable=False),
        sa.Column("evidence", sa.JSON(), nullable=False),
        sa.Column("recommendation", sa.Text(), server_default=sa.text("''"), nullable=False),
        sa.Column("references", sa.JSON(), nullable=False),
        sa.Column(
            "verification_status", sa.String(40), server_default="unverified", nullable=False
        ),
        sa.Column("source_id", sa.String(200), nullable=False),
        sa.Column("source_identifiers", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.String(40), nullable=False),
        sa.CheckConstraint("length(trim(source_id)) > 0", name=op.f("ck_findings_source_identity")),
        sa.ForeignKeyConstraint(
            ["result_id"], ["scan_results.id"], name="fk_findings_result_id_scan_results"
        ),
        sa.PrimaryKeyConstraint("id", name="pk_findings"),
    )
    op.create_index("ix_findings_result_id", "findings", ["result_id"])
    op.create_table(
        "reports",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("assessment_id", sa.Integer(), nullable=False),
        sa.Column("format", sa.String(10), nullable=False),
        sa.Column("snapshot_version", sa.Integer(), server_default="1", nullable=False),
        sa.Column("snapshot", sa.JSON(), nullable=False),
        sa.Column("file_key", sa.String(120), nullable=True),
        sa.Column("content_sha256", sa.String(64), nullable=True),
        sa.Column("created_at", sa.String(40), nullable=False),
        sa.CheckConstraint("format IN ('html', 'pdf')", name=op.f("ck_reports_format")),
        sa.CheckConstraint("snapshot_version > 0", name=op.f("ck_reports_snapshot_version")),
        sa.ForeignKeyConstraint(
            ["assessment_id"], ["assessments.id"], name="fk_reports_assessment_id_assessments"
        ),
        sa.PrimaryKeyConstraint("id", name="pk_reports"),
        sa.UniqueConstraint("id", "assessment_id", name="uq_reports_id_assessment_id"),
    )
    op.create_index("ix_reports_assessment_created_at", "reports", ["assessment_id", "created_at"])
    op.create_table(
        "report_scans",
        sa.Column("report_id", sa.Integer(), nullable=False),
        sa.Column("scan_id", sa.Integer(), nullable=False),
        sa.Column("assessment_id", sa.Integer(), nullable=False),
        sa.ForeignKeyConstraint(
            ["report_id", "assessment_id"],
            ["reports.id", "reports.assessment_id"],
            name="fk_report_scans_report_assessment",
        ),
        sa.ForeignKeyConstraint(
            ["scan_id", "assessment_id"],
            ["scans.id", "scans.assessment_id"],
            name="fk_report_scans_scan_assessment",
        ),
        sa.PrimaryKeyConstraint("report_id", "scan_id", name="pk_report_scans"),
    )
    op.create_index("ix_report_scans_scan_id", "report_scans", ["scan_id"])


def downgrade():
    op.drop_table("report_scans")
    op.drop_table("reports")
    op.drop_table("findings")
    op.drop_table("scan_results")
    op.drop_table("scans")
