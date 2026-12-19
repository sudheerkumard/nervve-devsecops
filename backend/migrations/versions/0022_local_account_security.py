# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Local-account security: password reset and email verification tokens (hashed, single use, expiring),
email_verified on users, and a SECURITY DEFINER token consumer for unauthenticated confirm calls.

Revision ID: 0022
Revises: 0021
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql as pg

revision = "0022"
down_revision = "0021"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("users", sa.Column("email_verified", sa.Boolean(), nullable=False, server_default=sa.text("false")))
    op.add_column("users", sa.Column("email_verified_at", sa.DateTime(timezone=True)))

    op.create_table(
        "local_account_tokens",
        sa.Column("id", pg.UUID(as_uuid=True), primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("tenant_id", pg.UUID(as_uuid=True), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True),
        sa.Column("user_id", pg.UUID(as_uuid=True), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True),
        sa.Column("purpose", sa.String(16), nullable=False),
        sa.Column("token_hash", sa.String(128), nullable=False, unique=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("used_at", sa.DateTime(timezone=True)),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.CheckConstraint("purpose IN ('reset','verify')", name="ck_local_token_purpose"),
    )
    op.execute("ALTER TABLE local_account_tokens ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE local_account_tokens FORCE ROW LEVEL SECURITY")
    op.execute("""CREATE POLICY tenant_isolation ON local_account_tokens
                  USING (tenant_id = myelin_current_tenant()) WITH CHECK (tenant_id = myelin_current_tenant())""")
    op.execute("CREATE POLICY admin_all ON local_account_tokens TO myelin_admin USING (true) WITH CHECK (true)")
    op.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON local_account_tokens TO myelin_app")
    op.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON local_account_tokens TO myelin_admin")

    # Sign-in lookup now also returns verification state and the organisation name.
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

    # Single-use token consumption for reset/verify links before a tenant session exists.
    op.execute("""
    CREATE OR REPLACE FUNCTION myelin_local_token_consume(p_token_hash text, p_purpose text)
    RETURNS TABLE(user_id uuid, tenant_id uuid, email text, tenant_slug text)
    LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = public, pg_temp AS $$
    DECLARE v_user uuid; v_tenant uuid;
    BEGIN
      UPDATE local_account_tokens
         SET used_at = now()
       WHERE token_hash = p_token_hash AND purpose = p_purpose
         AND used_at IS NULL AND expires_at > now()
      RETURNING local_account_tokens.user_id, local_account_tokens.tenant_id INTO v_user, v_tenant;
      IF NOT FOUND THEN
        RETURN;
      END IF;
      RETURN QUERY
        SELECT u.id, u.tenant_id, u.email::text, t.slug::text
          FROM users u JOIN tenants t ON t.id = u.tenant_id
         WHERE u.id = v_user AND u.issuer = 'local';
    END $$;
    """)

    op.execute("GRANT CREATE ON SCHEMA public TO myelin_admin")      # needed momentarily to take ownership (PostgreSQL 15+)
    for fn in ("myelin_local_accounts(text)",
               "myelin_local_token_consume(text,text)"):
        op.execute(f"ALTER FUNCTION {fn} OWNER TO myelin_admin")
        op.execute(f"REVOKE ALL ON FUNCTION {fn} FROM PUBLIC")
        op.execute(f"GRANT EXECUTE ON FUNCTION {fn} TO myelin_app")
    op.execute("REVOKE CREATE ON SCHEMA public FROM myelin_admin")


def downgrade() -> None:
    op.execute("DROP FUNCTION IF EXISTS myelin_local_token_consume(text,text)")
    op.execute("DROP FUNCTION IF EXISTS myelin_local_accounts(text)")
    op.execute("""
    CREATE FUNCTION myelin_local_accounts(p_email text)
    RETURNS TABLE(user_id uuid, tenant_id uuid, tenant_slug text, display_name text, roles jsonb,
                  password_hash text, mfa_enabled boolean, mfa_secret_enc text)
    LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
      SELECT u.id, u.tenant_id, t.slug, u.display_name, u.roles, u.password_hash, u.mfa_enabled, u.mfa_secret_enc
        FROM users u JOIN tenants t ON t.id = u.tenant_id
       WHERE u.issuer = 'local' AND lower(u.email) = lower(p_email) AND u.password_hash IS NOT NULL
    $$;
    """)
    op.execute("GRANT CREATE ON SCHEMA public TO myelin_admin")      # needed momentarily to take ownership (PostgreSQL 15+)
    op.execute("ALTER FUNCTION myelin_local_accounts(text) OWNER TO myelin_admin")
    op.execute("REVOKE ALL ON FUNCTION myelin_local_accounts(text) FROM PUBLIC")
    op.execute("GRANT EXECUTE ON FUNCTION myelin_local_accounts(text) TO myelin_app")
    op.execute("REVOKE CREATE ON SCHEMA public FROM myelin_admin")
    op.drop_table("local_account_tokens")
    op.drop_column("users", "email_verified_at")
    op.drop_column("users", "email_verified")
