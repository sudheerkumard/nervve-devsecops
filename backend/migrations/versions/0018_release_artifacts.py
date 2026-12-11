# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Release records for registered build artifacts (zip, NuGet, DACPAC ...): their SHA-256 and signature status.

Revision ID: 0018
Revises: 0017
"""
from alembic import op

revision = "0018"
down_revision = "0017"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.drop_constraint("ck_release_record_kind", "release_records")
    op.create_check_constraint("ck_release_record_kind", "release_records",
                               "kind IN ('stages','quality','pentest','promotion','deployment','gh_deploy','artifact')")


def downgrade() -> None:
    op.execute("DELETE FROM release_records WHERE kind = 'artifact'")
    op.drop_constraint("ck_release_record_kind", "release_records")
    op.create_check_constraint("ck_release_record_kind", "release_records",
                               "kind IN ('stages','quality','pentest','promotion','deployment','gh_deploy')")
