"""Phase 3: traffic anomalies table.

Revision ID: 0003_ai
Revises: 0002_rules
Create Date: 2026-12-17
"""

import sqlalchemy as sa

from alembic import op

revision = "0003_ai"
down_revision = "0002_rules"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "anomalies",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("event_id", sa.Integer(), nullable=False),
        sa.Column("host_id", sa.String(length=64), nullable=False),
        sa.Column("ts", sa.DateTime(), nullable=False),
        sa.Column("detected_at", sa.DateTime(), nullable=False),
        sa.Column("method", sa.String(length=32), nullable=False),
        sa.Column("score", sa.Float(), nullable=False),
        sa.Column("features", sa.JSON(), nullable=False),
        sa.Column("reasons", sa.JSON(), nullable=False),
        sa.Column("alert_id", sa.String(length=32), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(["event_id"], ["events.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["host_id"], ["agents.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["alert_id"], ["alerts.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_anomalies_event_id", "anomalies", ["event_id"], unique=True)
    op.create_index("ix_anomalies_host_id", "anomalies", ["host_id"])
    op.create_index("ix_anomalies_ts", "anomalies", ["ts"])


def downgrade() -> None:
    op.drop_index("ix_anomalies_ts", table_name="anomalies")
    op.drop_index("ix_anomalies_host_id", table_name="anomalies")
    op.drop_index("ix_anomalies_event_id", table_name="anomalies")
    op.drop_table("anomalies")
