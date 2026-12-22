#!/bin/sh
# Integration smoke test: actual PostgreSQL, ephemeral credentials, isolated network.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
name=lite-db-auth-test-$$
network=$name
cleanup() {
    docker rm -f "$name" >/dev/null 2>&1 || true
    docker network rm "$network" >/dev/null 2>&1 || true
}
trap cleanup EXIT HUP INT TERM
export POSTGRES_PASSWORD=$(openssl rand -hex 24)
export MYELIN_DB_APP_PASSWORD=$(openssl rand -hex 24)
export STALE_PW=$(openssl rand -hex 24)
docker network create "$network" >/dev/null
docker run -d --name "$name" --network "$network" --network-alias postgres \
    -e POSTGRES_USER=myelin_owner -e POSTGRES_DB=myelin \
    -e POSTGRES_PASSWORD -e MYELIN_DB_APP_PASSWORD -e STALE_PW \
    -v "$ROOT/deploy/compose/postgres-init-lite.sh:/docker-entrypoint-initdb.d/10-myelin.sh:ro" \
    postgres:16-alpine >/dev/null
ready=false
for i in $(seq 1 60); do
    if docker exec "$name" pg_isready -h postgres -U myelin_owner -d myelin >/dev/null 2>&1; then
        ready=true
        break
    fi
    sleep 2
done
[ "$ready" = true ] || { docker logs "$name"; exit 1; }
# Mirror the Windows launcher: transfer current host-side script over stdin, not a persistent bind.
auth() {
    docker exec -i "$name" sh -c 'tr -d "\r" | sh -s -- "$1"' -- "$1" < "$ROOT/deploy/compose/postgres-db-auth.sh"
}
sql() { docker exec -i "$name" psql -X -w -U myelin_owner -d myelin -v ON_ERROR_STOP=1 "$@"; }

auth check
# Simulate an initialized volume whose passwords no longer match the Compose
# environment. These are random throwaway credentials, never printed.
sql <<'SQL'
CREATE TABLE public.lite_recovery_test (marker integer);
INSERT INTO public.lite_recovery_test VALUES (42);
\getenv stale STALE_PW
ALTER ROLE myelin_owner PASSWORD :'stale';
ALTER ROLE myelin_api PASSWORD :'stale';
SQL
if auth check; then
    echo "Expected password mismatch." >&2
    exit 1
else
    [ "$?" -eq 10 ]
fi
# A second normal check must still fail rather than mutating the roles.
if auth check; then
    echo "Normal preflight unexpectedly changed credentials." >&2
    exit 1
else
    [ "$?" -eq 10 ]
fi
auth repair
auth check
[ "$(sql -Atqc 'SELECT marker FROM public.lite_recovery_test')" = 42 ]
# Good accounts should be an idempotent no-op.
auth repair
echo "PASS: verified drift detection, explicit repair, idempotence and preserved data on PostgreSQL 16."
