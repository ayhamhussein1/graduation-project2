"""Durable single-task admission, idempotency and worker ownership.

Revision ID: 0003
Revises: 0002
"""

from datetime import UTC, datetime

import sqlalchemy as sa
from alembic import op

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None


def upgrade():
    # This DML starts a SQLite transaction before the following DDL, including on
    # an empty database. SQLite's legacy driver otherwise auto-commits standalone
    # DDL. Existing 0002 jobs have no durable ownership, so cannot safely resume.
    op.execute(
        sa.text(
            "UPDATE scans SET status = 'interrupted', finished_at = :finished_at, "
            "failure_reason = :reason WHERE status IN ('queued', 'running')"
        ).bindparams(
            finished_at=datetime.now(UTC).isoformat(timespec="microseconds"),
            reason="Interrupted during job-control upgrade; no worker ownership existed.",
        )
    )
    # Native ADD COLUMN can attach this check without recreating the parent table
    # referenced by scan_results and report_scans. Never disable foreign keys.
    with op.batch_alter_table("scans", recreate="never") as batch:
        batch.add_column(
            sa.Column(
                "active_slot",
                sa.Integer(),
                sa.CheckConstraint(
                    "((status IN ('queued', 'running') AND active_slot IS NOT NULL "
                    "AND active_slot = 1) OR (status NOT IN ('queued', 'running') "
                    "AND active_slot IS NULL))",
                    name=op.f("ck_scans_active_slot"),
                ),
                nullable=True,
            )
        )
        batch.add_column(sa.Column("idempotency_key", sa.String(64), nullable=True))
        batch.add_column(sa.Column("run_token", sa.String(64), nullable=True))
        batch.add_column(sa.Column("worker_pid", sa.Integer(), nullable=True))
        batch.add_column(sa.Column("worker_started_at", sa.Float(), nullable=True))
        batch.add_column(sa.Column("child_pid", sa.Integer(), nullable=True))
        batch.add_column(sa.Column("child_started_at", sa.Float(), nullable=True))
        batch.add_column(sa.Column("heartbeat_at", sa.String(40), nullable=True))
        batch.add_column(sa.Column("log_cursor", sa.Integer(), server_default="0", nullable=False))
        batch.create_index("uq_scans_active_slot", ["active_slot"], unique=True)
        batch.create_index("uq_scans_idempotency_key", ["idempotency_key"], unique=True)


def downgrade():
    bind = op.get_bind()
    active = bind.execute(
        sa.text("SELECT count(*) FROM scans WHERE status IN ('queued', 'running')")
    ).scalar_one()
    if active:
        raise RuntimeError("Resolve active jobs before removing durable job control.")
    # Start the same transactional DDL boundary without changing historical data.
    op.execute(sa.text("UPDATE scans SET status = status WHERE 0"))
    with op.batch_alter_table("scans", recreate="never") as batch:
        batch.drop_index("uq_scans_idempotency_key")
        batch.drop_index("uq_scans_active_slot")
        for name in (
            "log_cursor",
            "heartbeat_at",
            "child_started_at",
            "child_pid",
            "worker_started_at",
            "worker_pid",
            "run_token",
            "idempotency_key",
            "active_slot",
        ):
            batch.drop_column(name)
