# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""SCIM 2.0 users and groups provisioned by the identity provider (Enterprise), isolated per tenant with row-level security.

Revision ID: 0019
Revises: 0018
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql as pg

revision = "0019"
down_revision = "0018"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "scim_objects",
        sa.Column("id", pg.UUID(as_uuid=True), primary_key=True),
        sa.Column("tenant_id", pg.UUID(as_uuid=True), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True),
        sa.Column("kind", sa.String(8), nullable=False),
        sa.Column("key", sa.String(320), nullable=False),
        sa.Column("doc", pg.JSONB, nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.UniqueConstraint("tenant_id", "kind", "key", name="uq_scim_key"),
        sa.CheckConstraint("kind IN ('User','Group')", name="ck_scim_kind"),
    )
    op.execute("ALTER TABLE scim_objects ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE scim_objects FORCE ROW LEVEL SECURITY")
    op.execute("""CREATE POLICY tenant_isolation ON scim_objects
                  USING (tenant_id = myelin_current_tenant()) WITH CHECK (tenant_id = myelin_current_tenant())""")
    op.execute("CREATE POLICY admin_all ON scim_objects TO myelin_admin USING (true) WITH CHECK (true)")
    op.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON scim_objects TO myelin_app")
    op.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON scim_objects TO myelin_admin")


def downgrade() -> None:
    op.drop_table("scim_objects")
