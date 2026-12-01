# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Personal access tokens: an API key that belongs to one signed-in person. It acts as that person (their
subject and email appear in the audit log), never with more roles than the person holds, and stops working
when it expires, is revoked, or the person loses the roles it was created with.

Revision ID: 0016
Revises: 0015
"""
import sqlalchemy as sa
from alembic import op

revision = "0016"
down_revision = "0015"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("api_keys", sa.Column("kind", sa.String(16), nullable=False, server_default="service"))
    op.add_column("api_keys", sa.Column("owner_issuer", sa.String(512)))
    op.add_column("api_keys", sa.Column("owner_subject", sa.String(256)))
    op.add_column("api_keys", sa.Column("owner_email", sa.String(320)))
    op.create_check_constraint("ck_api_keys_kind", "api_keys",
                               "kind IN ('service','personal') AND (kind = 'service' OR (owner_issuer IS NOT NULL AND owner_subject IS NOT NULL))")
    op.create_index("ix_api_keys_owner", "api_keys", ["tenant_id", "owner_issuer", "owner_subject"])


def downgrade() -> None:
    op.drop_index("ix_api_keys_owner", table_name="api_keys")
    op.drop_constraint("ck_api_keys_kind", "api_keys")
    for c in ("owner_email", "owner_subject", "owner_issuer", "kind"):
        op.drop_column("api_keys", c)
