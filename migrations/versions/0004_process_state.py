"""Distinguish unregistered launches from confirmed process cleanup.

Revision ID: 0004
Revises: 0003
"""

import sqlalchemy as sa
from alembic import op

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None


def upgrade():
    # Start a real SQLite transaction before native DDL, even for an empty DB.
    # Do not recreate scans: evidence and report membership reference its keys.
    op.execute(sa.text("UPDATE scans SET status = status WHERE 0"))
    with op.batch_alter_table("scans", recreate="never") as batch:
        batch.add_column(
            sa.Column(
                "process_state",
                sa.String(20),
                sa.CheckConstraint(
                    "process_state IN ('not_started', 'launch_pending', 'registered', 'cleaned')",
                    name=op.f("ck_scans_process_state"),
                ),
                nullable=False,
                server_default="not_started",
            )
        )
    # A running legacy row without a recorded PID may already have launched its
    # child. Conservatively retain that uncertainty instead of implying cleanup.
    op.execute(
        sa.text(
            "UPDATE scans SET process_state = CASE "
            "WHEN status = 'running' AND child_pid IS NOT NULL THEN 'registered' "
            "WHEN status = 'running' THEN 'launch_pending' "
            "WHEN status = 'queued' THEN 'not_started' ELSE 'cleaned' END"
        )
    )


def downgrade():
    active = (
        op.get_bind()
        .execute(sa.text("SELECT count(*) FROM scans WHERE status IN ('queued', 'running')"))
        .scalar_one()
    )
    if active:
        raise RuntimeError("Resolve active jobs before removing durable process ownership state.")
    op.execute(sa.text("UPDATE scans SET status = status WHERE 0"))
    with op.batch_alter_table("scans", recreate="never") as batch:
        batch.drop_column("process_state")
