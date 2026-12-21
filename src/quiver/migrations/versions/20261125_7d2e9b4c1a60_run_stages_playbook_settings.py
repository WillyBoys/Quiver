"""run stages and playbook settings

Revision ID: 7d2e9b4c1a60
Revises: 3c8f1a7d2e4b
Create Date: 2026-11-25 10:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "7d2e9b4c1a60"
down_revision: str | None = "3c8f1a7d2e4b"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "engagements",
        sa.Column(
            "playbook_settings",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default="{}",
            nullable=False,
        ),
    )
    op.add_column("runs", sa.Column("stage", sa.String(length=30), nullable=True))
    op.add_column("runs", sa.Column("stage_started_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column(
        "runs", sa.Column("cancel_requested_at", sa.DateTime(timezone=True), nullable=True)
    )
    op.add_column("runs", sa.Column("requested_by", sa.Uuid(), nullable=True))
    op.create_foreign_key(
        op.f("fk_runs_requested_by_users"), "runs", "users", ["requested_by"], ["id"]
    )
    op.create_index(
        "uq_runs_running",
        "runs",
        ["engagement_id"],
        unique=True,
        postgresql_where=sa.text("status = 'running'"),
    )


def downgrade() -> None:
    op.drop_index(
        "uq_runs_running", table_name="runs", postgresql_where=sa.text("status = 'running'")
    )
    op.drop_constraint(op.f("fk_runs_requested_by_users"), "runs", type_="foreignkey")
    op.drop_column("runs", "requested_by")
    op.drop_column("runs", "cancel_requested_at")
    op.drop_column("runs", "stage_started_at")
    op.drop_column("runs", "stage")
    op.drop_column("engagements", "playbook_settings")
