# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Let a tenant administrator rename their own organisation from the console.

Only the name column becomes writable for the application role; row-level security (tenant_self) still limits every
statement to the caller's own tenant row.

Revision ID: 0012
Revises: 0011
"""
from alembic import op

revision = "0012"
down_revision = "0011"
branch_labels = None
depends_on = None


def upgrade():
    op.execute("GRANT UPDATE (name) ON tenants TO myelin_app")


def downgrade():
    op.execute("REVOKE UPDATE (name) ON tenants FROM myelin_app")
