# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Release manifests, observed deployed state, application classification and emergency access grants as release record kinds.

Revision ID: 0020
Revises: 0019
"""
from alembic import op

revision = "0020"
down_revision = "0019"
branch_labels = None
depends_on = None

OLD = "'stages','quality','pentest','promotion','deployment','gh_deploy','artifact'"
NEW = OLD + ",'manifest','observed','classification','emergency'"


def upgrade() -> None:
    op.drop_constraint("ck_release_record_kind", "release_records")
    op.create_check_constraint("ck_release_record_kind", "release_records", f"kind IN ({NEW})")


def downgrade() -> None:
    op.execute("DELETE FROM release_records WHERE kind IN ('manifest','observed','classification','emergency')")
    op.drop_constraint("ck_release_record_kind", "release_records")
    op.create_check_constraint("ck_release_record_kind", "release_records", f"kind IN ({OLD})")
