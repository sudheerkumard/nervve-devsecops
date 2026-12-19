# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Built-in local accounts: password hash and TOTP MFA on users, plus two SECURITY DEFINER helpers
for sign-in and self-service workspace creation (the application role cannot read other tenants or
insert tenants). Works beside OIDC/Keycloak.

Revision ID: 0021
Revises: 0020
"""
from alembic import op
import sqlalchemy as sa

revision = "0021"
down_revision = "0020"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("users", sa.Column("password_hash", sa.String(256)))
    op.add_column("users", sa.Column("mfa_secret_enc", sa.Text()))
    op.add_column("users", sa.Column("mfa_enabled", sa.Boolean(), nullable=False, server_default=sa.text("false")))
    op.execute("CREATE INDEX ix_users_local_email ON users (lower(email)) WHERE password_hash IS NOT NULL")

    # Look up local accounts by email before a tenant is known (sign-in).
    op.execute("""
    CREATE OR REPLACE FUNCTION myelin_local_accounts(p_email text)
    RETURNS TABLE(user_id uuid, tenant_id uuid, tenant_slug text, display_name text, roles jsonb,
                  password_hash text, mfa_enabled boolean, mfa_secret_enc text)
    LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
      SELECT u.id, u.tenant_id, t.slug, u.display_name, u.roles, u.password_hash, u.mfa_enabled, u.mfa_secret_enc
        FROM users u JOIN tenants t ON t.id = u.tenant_id
       WHERE u.issuer = 'local' AND lower(u.email) = lower(p_email) AND u.password_hash IS NOT NULL
    $$;
    """)

    # Self-service registration: create a tenant and its first local user (owner) atomically.
    op.execute("""
    CREATE OR REPLACE FUNCTION myelin_local_register(p_email text, p_name text, p_password_hash text,
                                                      p_slug text, p_tenant_name text)
    RETURNS jsonb
    LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = public, pg_temp AS $$
    DECLARE v_tenant uuid := gen_random_uuid(); v_user uuid := gen_random_uuid();
    BEGIN
      INSERT INTO tenants (id, slug, name, plan, devs, region, status, settings, created_at)
      VALUES (v_tenant, p_slug, p_tenant_name, 'enterprise', 0, '', 'active',
              jsonb_build_object('retention_days', jsonb_build_object('default', 2555),
                                 'require_mfa', false, 'local_accounts', true), now());
      INSERT INTO users (id, tenant_id, issuer, subject, email, display_name, roles, last_login_at,
                         password_hash, mfa_enabled)
      VALUES (v_user, v_tenant, 'local', lower(p_email), lower(p_email), p_name, '["tenant_admin"]'::jsonb,
              now(), p_password_hash, false);
      RETURN jsonb_build_object('user_id', v_user, 'tenant_id', v_tenant);
    END $$;
    """)

    op.execute("GRANT CREATE ON SCHEMA public TO myelin_admin")      # needed momentarily to take ownership (PostgreSQL 15+)
    for fn in ("myelin_local_accounts(text)",
               "myelin_local_register(text,text,text,text,text)"):
        op.execute(f"ALTER FUNCTION {fn} OWNER TO myelin_admin")
        op.execute(f"REVOKE ALL ON FUNCTION {fn} FROM PUBLIC")
        op.execute(f"GRANT EXECUTE ON FUNCTION {fn} TO myelin_app")
    op.execute("REVOKE CREATE ON SCHEMA public FROM myelin_admin")


def downgrade() -> None:
    op.execute("DROP FUNCTION IF EXISTS myelin_local_register(text,text,text,text,text)")
    op.execute("DROP FUNCTION IF EXISTS myelin_local_accounts(text)")
    op.execute("DROP INDEX IF EXISTS ix_users_local_email")
    op.drop_column("users", "mfa_enabled")
    op.drop_column("users", "mfa_secret_enc")
    op.drop_column("users", "password_hash")
