# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Triage memories: decisions the organisation has made about a kind of finding, learned from repeated triage and
applied to new findings once a person approves them.

Revision ID: 0013
Revises: 0012
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql as pg

revision = "0013"
down_revision = "0012"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "triage_memories",
        sa.Column("id", sa.String(40), primary_key=True),
        sa.Column("tenant_id", pg.UUID(as_uuid=True), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True),
        sa.Column("status", sa.String(16), nullable=False, server_default="suggested"),
        sa.Column("data", pg.JSONB(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.CheckConstraint("status IN ('suggested','active','disabled')", name="ck_triage_memory_status"),
    )
    op.execute("ALTER TABLE triage_memories ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE triage_memories FORCE ROW LEVEL SECURITY")
    op.execute("""CREATE POLICY tenant_isolation ON triage_memories
        USING (tenant_id = myelin_current_tenant())
        WITH CHECK (tenant_id = myelin_current_tenant())""")
    op.execute("CREATE POLICY admin_all ON triage_memories TO myelin_admin USING (true) WITH CHECK (true)")
    op.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON triage_memories TO myelin_app")
    op.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON triage_memories TO myelin_admin")


def downgrade() -> None:
    op.drop_table("triage_memories")
