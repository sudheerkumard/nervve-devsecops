# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Per-tenant feature configuration (for example AI assistant access, scheduled reports), kept apart from
tenants.settings: the API login may change feature configuration but never the tenant's security settings (MFA
policy, retention), which stay writable only by the owner role.

Revision ID: 0015
Revises: 0014
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql as pg

revision = "0015"
down_revision = "0014"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "tenant_feature_settings",
        sa.Column("tenant_id", pg.UUID(as_uuid=True), sa.ForeignKey("tenants.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("key", sa.String(64), primary_key=True),
        sa.Column("value", pg.JSONB(), nullable=False),
        sa.Column("updated_by", sa.String(200)),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
    )
    op.execute("ALTER TABLE tenant_feature_settings ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE tenant_feature_settings FORCE ROW LEVEL SECURITY")
    op.execute("""CREATE POLICY tenant_isolation ON tenant_feature_settings
        USING (tenant_id = myelin_current_tenant())
        WITH CHECK (tenant_id = myelin_current_tenant())""")
    op.execute("CREATE POLICY admin_all ON tenant_feature_settings TO myelin_admin USING (true) WITH CHECK (true)")
    op.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON tenant_feature_settings TO myelin_app")
    op.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON tenant_feature_settings TO myelin_admin")


def downgrade() -> None:
    op.drop_table("tenant_feature_settings")
