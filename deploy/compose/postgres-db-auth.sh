#!/bin/sh
# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
# Run inside the dedicated Light Core PostgreSQL container. Never expose the
# configured secrets in command arguments, logs, or SQL literals.
set -eu
export LC_ALL=C

mode=${1:-check}
case "$mode" in check|repair) ;; *) echo "Usage: postgres-db-auth.sh check|repair" >&2; exit 20 ;; esac
if [ "${POSTGRES_USER:-}" != myelin_owner ] || [ "${POSTGRES_DB:-}" != myelin ] ||
   [ -z "${POSTGRES_PASSWORD:-}" ] || [ -z "${MYELIN_DB_APP_PASSWORD:-}" ]; then
    echo "Refusing: expected configured Light Core database accounts and nonempty secrets." >&2
    exit 20
fi

check_role() {
    role=$1
    secret=$2
    # The service hostname uses the container network, not the trusted local
    # Unix socket. This actually checks the password used by migrate/the API.
    if result=$(PGPASSWORD="$secret" PGCONNECT_TIMEOUT=10 psql -X -w -h postgres -p 5432 \
        -U "$role" -d myelin -Atqc 'SELECT 1' 2>&1); then
        echo "Database account $role: authenticated."
        return 0
    fi
    case "$result" in
        *"password authentication failed"*)
            echo "Database account $role: password mismatch." >&2
            return 10 ;;
        *)
            echo "Database account $role: other connection or access error; no automatic repair." >&2
            return 20 ;;
    esac
}
local_psql() {
    # Use only the existing local socket authentication as the existing owner.
    # Never edit pg_hba.conf or make remote password authentication permissive.
    PGCONNECT_TIMEOUT=10 psql -X -w -h /var/run/postgresql -p 5432 \
        -U myelin_owner -d myelin -v ON_ERROR_STOP=1 "$@"
}
change_password() {
    role=$1
    secret=$2
    # psql's \password prompts twice on stdin without a TTY and sends a
    # password verifier rather than embedding the cleartext in ALTER ROLE SQL.
    # printf is a shell builtin; the secret is never passed to Docker arguments.
    if ! printf '%s\n%s\n' "$secret" "$secret" |
        PGOPTIONS='-c password_encryption=scram-sha-256' local_psql -q -c "\\password $role" >/dev/null 2>&1; then
        echo "Could not update $role using the existing local owner. Restore the original credentials or use the documented interactive recovery." >&2
        return 20
    fi
    echo "Synchronized the password for $role."
}

owner_status=0
app_status=0
check_role myelin_owner "$POSTGRES_PASSWORD" || owner_status=$?
check_role myelin_api "$MYELIN_DB_APP_PASSWORD" || app_status=$?
if [ "$owner_status" -eq 20 ] || [ "$app_status" -eq 20 ]; then
    exit 20
fi
if [ "$owner_status" -eq 0 ] && [ "$app_status" -eq 0 ]; then
    echo "Both Light Core database accounts are ready."
    exit 0
fi
if [ "$mode" = check ]; then
    exit 10
fi

# Require the expected existing privileged owner and least-privilege login;
# never create/drop roles or grant privileges during credential recovery.
if ! roles=$(local_psql -Atqc "SELECT count(*) FROM pg_roles WHERE (rolname='myelin_owner' AND rolcanlogin AND rolsuper) OR (rolname='myelin_api' AND rolcanlogin AND NOT rolsuper AND NOT rolbypassrls AND NOT rolcreatedb AND NOT rolcreaterole)" 2>/dev/null) ||
    [ "$roles" != 2 ]; then
    echo "Refusing repair: local administrative access or expected account roles are unavailable." >&2
    exit 20
fi

if [ "$owner_status" -eq 10 ]; then
    change_password myelin_owner "$POSTGRES_PASSWORD" || exit 20
fi
if [ "$app_status" -eq 10 ]; then
    change_password myelin_api "$MYELIN_DB_APP_PASSWORD" || exit 20
fi
check_role myelin_owner "$POSTGRES_PASSWORD" || exit 20
check_role myelin_api "$MYELIN_DB_APP_PASSWORD" || exit 20
echo "Light Core database credentials verified; existing data and permissions preserved."
