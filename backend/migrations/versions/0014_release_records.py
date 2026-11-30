# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Release promotion: stage rules, test / coverage and penetration-test evidence, and promotion requests with their
checks and approvals.

Revision ID: 0014
Revises: 0013
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql as pg

revision = "0014"
down_revision = "0013"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "release_records",
        sa.Column("id", sa.String(40), primary_key=True),
        sa.Column("tenant_id", pg.UUID(as_uuid=True), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column("repo", sa.String(300)),
        sa.Column("commit_sha", sa.String(64)),
        sa.Column("stage", sa.String(40)),
        sa.Column("status", sa.String(24)),
        sa.Column("data", pg.JSONB(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.CheckConstraint("kind IN ('stages','quality','pentest','promotion')", name="ck_release_record_kind"),
    )
    op.create_index("ix_release_records_lookup", "release_records", ["tenant_id", "kind", "repo", "commit_sha"])
    op.execute("ALTER TABLE release_records ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE release_records FORCE ROW LEVEL SECURITY")
    op.execute("""CREATE POLICY tenant_isolation ON release_records
        USING (tenant_id = myelin_current_tenant())
        WITH CHECK (tenant_id = myelin_current_tenant())""")
    op.execute("CREATE POLICY admin_all ON release_records TO myelin_admin USING (true) WITH CHECK (true)")
    op.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON release_records TO myelin_app")
    op.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON release_records TO myelin_admin")


def downgrade() -> None:
    op.drop_table("release_records")
