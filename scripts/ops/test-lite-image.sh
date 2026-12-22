#!/usr/bin/env bash
# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
# CI only: disposable project and database, never reuse a developer's existing data.
set -euo pipefail
: "${MYELIN_LITE_IMAGE:?set the image built by CI}"
root="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$root"
env_file="$(mktemp)"
project="myelin-lite-image-ci-$$"
export MYELIN_IDP_FILE=./config/backend/identity-providers.lite-local.yaml
export MYELIN_PUBLIC_URL=https://localhost:8445
export MYELIN_LOCAL_AUTH=1
export MYELIN_ALLOW_REGISTRATION=1
export MYELIN_REQUIRE_EMAIL_VERIFICATION=0
export MYELIN_PLATFORM_PULL_POLICY=missing # CI PR image is local, not published
export MYELIN_LITE_API_PORT=18080
# Generate isolated credentials, never print them or read the user's enterprise.env.
python - "$env_file" <<'PY'
import base64
import secrets
import sys
with open(sys.argv[1], "w") as f:
    for key in ("MYELIN_DB_OWNER_PASSWORD", "MYELIN_DB_APP_PASSWORD",
                "MYELIN_SESSION_SECRET", "MYELIN_API_KEY_PEPPER"):
        f.write(f"{key}={secrets.token_urlsafe(36)}\n")
    f.write("MYELIN_EVIDENCE_SIGNING_KEY=" + base64.b64encode(secrets.token_bytes(32)).decode() + "\n")
PY
compose=(docker compose -p "$project" -f docker-compose.lite.yml --env-file "$env_file")
cleanup() {
    "${compose[@]}" --profile local-https down -v >/dev/null 2>&1 || true
    rm -f "$env_file"
}
trap cleanup EXIT
"${compose[@]}" up -d postgres migrate myelin-api
for attempt in $(seq 1 60); do
    if curl -fsS --max-time 3 "http://127.0.0.1:18080/auth/local/config" |
        python -c 'import json,sys; d=json.load(sys.stdin); assert d["enabled"] and d["registration"]'; then
        echo "Built image supports local account registration after database migrations."
        if [[ "${MYELIN_BROWSER_SMOKE:-0}" == 1 ]]; then
            "${compose[@]}" --profile local-https up -d edge-local
            for tls_attempt in $(seq 1 30); do
                if curl -kfsS --max-time 3 https://localhost:8445/api/health >/dev/null; then break; fi
                sleep 2
            done
            python scripts/ops/test-console-browser.py --live-url https://localhost:8445
        fi
        exit 0
    fi
    sleep 2
done
"${compose[@]}" ps
"${compose[@]}" logs --no-color --tail 40 migrate myelin-api
exit 1
