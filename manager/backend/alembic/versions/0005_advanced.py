"""Phase 5: tenants, YARA rules and threat-intel cache.

Revision ID: 0005_advanced
Revises: 0004_response
Create Date: 2026-12-19
"""

import sqlalchemy as sa

from alembic import op

revision = "0005_advanced"
down_revision = "0004_response"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "tenants",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("description", sa.String(length=500), nullable=False, server_default=""),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.execute(
        "INSERT INTO tenants (id, name, description, is_active, created_at) "
        "VALUES ('default', 'Default Tenant', '', 1, CURRENT_TIMESTAMP)"
    )

    with op.batch_alter_table("users") as batch_op:
        batch_op.add_column(
            sa.Column("tenant_id", sa.String(length=64), nullable=False, server_default="default")
        )
        batch_op.create_foreign_key(
            "fk_users_tenant_id", "tenants", ["tenant_id"], ["id"], ondelete="RESTRICT"
        )
        batch_op.create_index("ix_users_tenant_id", ["tenant_id"])

    with op.batch_alter_table("agents") as batch_op:
        batch_op.add_column(
            sa.Column("tenant_id", sa.String(length=64), nullable=False, server_default="default")
        )
        batch_op.create_foreign_key(
            "fk_agents_tenant_id", "tenants", ["tenant_id"], ["id"], ondelete="RESTRICT"
        )
        batch_op.create_index("ix_agents_tenant_id", ["tenant_id"])

    op.create_table(
        "yara_rules",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("description", sa.String(length=500), nullable=False, server_default=""),
        sa.Column("source", sa.Text(), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("severity", sa.String(length=16), nullable=False, server_default="medium"),
        sa.Column("tags", sa.JSON(), nullable=False),
        sa.Column("is_builtin", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_yara_rules_enabled", "yara_rules", ["enabled"])

    op.create_table(
        "threat_intel_cache",
        sa.Column("indicator", sa.String(length=255), nullable=False),
        sa.Column("source", sa.String(length=32), nullable=False),
        sa.Column("indicator_type", sa.String(length=16), nullable=False),
        sa.Column("verdict", sa.String(length=16), nullable=False, server_default="unknown"),
        sa.Column("score", sa.Float(), nullable=False, server_default="0"),
        sa.Column("malicious_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("total_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("raw", sa.JSON(), nullable=False),
        sa.Column("checked_at", sa.DateTime(), nullable=False),
        sa.PrimaryKeyConstraint("indicator", "source"),
    )


def downgrade() -> None:
    op.drop_table("threat_intel_cache")
    op.drop_index("ix_yara_rules_enabled", table_name="yara_rules")
    op.drop_table("yara_rules")
    with op.batch_alter_table("agents") as batch_op:
        batch_op.drop_constraint("fk_agents_tenant_id", type_="foreignkey")
        batch_op.drop_index("ix_agents_tenant_id")
        batch_op.drop_column("tenant_id")
    with op.batch_alter_table("users") as batch_op:
        batch_op.drop_constraint("fk_users_tenant_id", type_="foreignkey")
        batch_op.drop_index("ix_users_tenant_id")
        batch_op.drop_column("tenant_id")
    op.drop_table("tenants")
