# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Release records for deployment outcomes (DORA metrics) and for deployments held by a GitHub deployment protection
rule until the release gate decides.

Revision ID: 0017
Revises: 0016
"""
from alembic import op

revision = "0017"
down_revision = "0016"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.drop_constraint("ck_release_record_kind", "release_records")
    op.create_check_constraint("ck_release_record_kind", "release_records",
                               "kind IN ('stages','quality','pentest','promotion','deployment','gh_deploy')")


def downgrade() -> None:
    op.execute("DELETE FROM release_records WHERE kind IN ('deployment','gh_deploy')")
    op.drop_constraint("ck_release_record_kind", "release_records")
    op.create_check_constraint("ck_release_record_kind", "release_records", "kind IN ('stages','quality','pentest','promotion')")
