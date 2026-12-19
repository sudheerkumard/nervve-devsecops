# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Local-account administration: disabled flag on users, invite tokens, and the sign-in lookup
returns verification and disabled state so policy checks happen before a session is created.

Revision ID: 0023
Revises: 0022
"""
from alembic import op
import sqlalchemy as sa

revision = "0023"
down_revision = "0022"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("users", sa.Column("disabled", sa.Boolean(), nullable=False, server_default=sa.text("false")))
    op.execute("ALTER TABLE local_account_tokens DROP CONSTRAINT ck_local_token_purpose")
    op.execute("ALTER TABLE local_account_tokens ADD CONSTRAINT ck_local_token_purpose "
               "CHECK (purpose IN ('reset','verify','invite'))")

    op.execute("DROP FUNCTION IF EXISTS myelin_local_accounts(text)")
    op.execute("""
    CREATE FUNCTION myelin_local_accounts(p_email text)
    RETURNS TABLE(user_id uuid, tenant_id uuid, tenant_slug text, tenant_name text, display_name text, roles jsonb,
                  password_hash text, mfa_enabled boolean, mfa_secret_enc text, email_verified boolean, disabled boolean)
    LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
      SELECT u.id, u.tenant_id, t.slug, t.name, u.display_name, u.roles, u.password_hash, u.mfa_enabled,
             u.mfa_secret_enc, u.email_verified, u.disabled
        FROM users u JOIN tenants t ON t.id = u.tenant_id
       WHERE u.issuer = 'local' AND lower(u.email) = lower(p_email) AND u.password_hash IS NOT NULL
    $$;
    """)
    op.execute("GRANT CREATE ON SCHEMA public TO myelin_admin")      # needed momentarily to take ownership (PostgreSQL 15+)
    op.execute("ALTER FUNCTION myelin_local_accounts(text) OWNER TO myelin_admin")
    op.execute("REVOKE ALL ON FUNCTION myelin_local_accounts(text) FROM PUBLIC")
    op.execute("GRANT EXECUTE ON FUNCTION myelin_local_accounts(text) TO myelin_app")
    op.execute("REVOKE CREATE ON SCHEMA public FROM myelin_admin")


def downgrade() -> None:
    op.execute("DROP FUNCTION IF EXISTS myelin_local_accounts(text)")
    op.execute("""
    CREATE FUNCTION myelin_local_accounts(p_email text)
    RETURNS TABLE(user_id uuid, tenant_id uuid, tenant_slug text, tenant_name text, display_name text, roles jsonb,
                  password_hash text, mfa_enabled boolean, mfa_secret_enc text, email_verified boolean)
    LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
      SELECT u.id, u.tenant_id, t.slug, t.name, u.display_name, u.roles, u.password_hash, u.mfa_enabled,
             u.mfa_secret_enc, u.email_verified
        FROM users u JOIN tenants t ON t.id = u.tenant_id
       WHERE u.issuer = 'local' AND lower(u.email) = lower(p_email) AND u.password_hash IS NOT NULL
    $$;
    """)
    op.execute("GRANT CREATE ON SCHEMA public TO myelin_admin")      # needed momentarily to take ownership (PostgreSQL 15+)
    op.execute("ALTER FUNCTION myelin_local_accounts(text) OWNER TO myelin_admin")
    op.execute("REVOKE ALL ON FUNCTION myelin_local_accounts(text) FROM PUBLIC")
    op.execute("GRANT EXECUTE ON FUNCTION myelin_local_accounts(text) TO myelin_app")
    op.execute("REVOKE CREATE ON SCHEMA public FROM myelin_admin")
    op.execute("ALTER TABLE local_account_tokens DROP CONSTRAINT ck_local_token_purpose")
    op.execute("ALTER TABLE local_account_tokens ADD CONSTRAINT ck_local_token_purpose CHECK (purpose IN ('reset','verify'))")
    op.drop_column("users", "disabled")
