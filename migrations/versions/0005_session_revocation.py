"""Revoke copied signed sessions on login and logout.

Revision ID: 0005
Revises: 0004
"""

import sqlalchemy as sa
from alembic import op

revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None


def upgrade():
    # Start SQLite's transaction before native DDL. Accounts are referenced by
    # assessments: preserve the table and every existing identifier and secret.
    op.execute(sa.text("UPDATE accounts SET username = username WHERE 0"))
    with op.batch_alter_table("accounts", recreate="never") as batch:
        batch.add_column(
            sa.Column(
                "session_version",
                sa.Integer,
                sa.CheckConstraint(
                    "session_version >= 0", name=op.f("ck_accounts_session_version")
                ),
                nullable=False,
                server_default="0",
            )
        )


def downgrade():
    active = (
        op.get_bind()
        .execute(sa.text("SELECT count(*) FROM scans WHERE status IN ('queued', 'running')"))
        .scalar_one()
    )
    if active:
        raise RuntimeError("Resolve active jobs before removing persisted session revocation.")
    op.execute(sa.text("UPDATE accounts SET username = username WHERE 0"))
    with op.batch_alter_table("accounts", recreate="never") as batch:
        batch.drop_column("session_version")
