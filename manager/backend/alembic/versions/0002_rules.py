"""Phase 2: configurable detection rules table.

Revision ID: 0002_rules
Revises: 0001_initial
Create Date: 2026-12-17
"""

import sqlalchemy as sa

from alembic import op

revision = "0002_rules"
down_revision = "0001_initial"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "rules",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("description", sa.String(length=500), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("event_type", sa.String(length=64), nullable=False),
        sa.Column("category", sa.String(length=64), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("kind", sa.String(length=16), nullable=False),
        sa.Column("priority", sa.Integer(), nullable=False),
        sa.Column("definition", sa.JSON(), nullable=False),
        sa.Column("is_builtin", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_rules_enabled", "rules", ["enabled"])
    op.create_index("ix_rules_event_type", "rules", ["event_type"])
    op.create_index("ix_rules_category", "rules", ["category"])
    op.create_index("ix_rules_severity", "rules", ["severity"])


def downgrade() -> None:
    op.drop_index("ix_rules_severity", table_name="rules")
    op.drop_index("ix_rules_category", table_name="rules")
    op.drop_index("ix_rules_event_type", table_name="rules")
    op.drop_index("ix_rules_enabled", table_name="rules")
    op.drop_table("rules")
