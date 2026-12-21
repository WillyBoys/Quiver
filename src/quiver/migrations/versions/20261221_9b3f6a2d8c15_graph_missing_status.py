"""graph missing status: entity status 'missing', relationship status

Revision ID: 9b3f6a2d8c15
Revises: 7d2e9b4c1a60
Create Date: 2026-12-21 10:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "9b3f6a2d8c15"
down_revision: str | None = "7d2e9b4c1a60"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.drop_constraint(op.f("ck_entities_entity_status"), "entities", type_="check")
    op.create_check_constraint(
        op.f("ck_entities_entity_status"), "entities", "status IN ('active', 'missing')"
    )
    op.add_column(
        "relationships",
        sa.Column(
            "status",
            sa.Enum(
                "active",
                "missing",
                name="relationship_status",
                native_enum=False,
                create_constraint=False,
                length=20,
            ),
            server_default="active",
            nullable=False,
        ),
    )
    op.create_check_constraint(
        op.f("ck_relationships_relationship_status"),
        "relationships",
        "status IN ('active', 'missing')",
    )


def downgrade() -> None:
    op.drop_constraint(op.f("ck_relationships_relationship_status"), "relationships", type_="check")
    op.drop_column("relationships", "status")
    op.execute("UPDATE entities SET status = 'active' WHERE status = 'missing'")
    op.drop_constraint(op.f("ck_entities_entity_status"), "entities", type_="check")
    op.create_check_constraint(
        op.f("ck_entities_entity_status"), "entities", "status IN ('active')"
    )
