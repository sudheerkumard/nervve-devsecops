#!/bin/sh
# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
# Turn on the RAT Flea DevSec sign-in theme for an existing Keycloak realm (new installations get it from the
# realm import). Usage, from the repository folder:  sh scripts/ops/set-login-theme.sh [env-file]
set -eu
ENV_FILE="${1:-config/backend/enterprise.env}"; REALM="${REALM:-myelin}"; THEME="${THEME:-ratflea}"; NAME="${NAME:-RAT Flea DevSec}"
val() { sed -n "s/^[[:space:]]*$1[[:space:]]*=[[:space:]]*//p" "$ENV_FILE" | tail -1 | tr -d '"'"'"; }
USER_NAME="$(val KEYCLOAK_ADMIN_USER)"; USER_NAME="${USER_NAME:-kcadmin}"; PASS="$(val KEYCLOAK_ADMIN_PASSWORD)"
[ -n "$PASS" ] || { echo "KEYCLOAK_ADMIN_PASSWORD is not set in $ENV_FILE" >&2; exit 1; }
DC="docker compose -f docker-compose.enterprise.yml --env-file $ENV_FILE"
$DC exec -T keycloak /opt/keycloak/bin/kcadm.sh config credentials --server http://localhost:8080 --realm master \
  --user "$USER_NAME" --password "$PASS" --config /tmp/kcadm.config
$DC exec -T keycloak /opt/keycloak/bin/kcadm.sh update "realms/$REALM" -s "loginTheme=$THEME" -s "displayName=$NAME" -s "displayNameHtml=$NAME" --config /tmp/kcadm.config
$DC exec -T keycloak rm -f /tmp/kcadm.config
echo "Login theme '$THEME' is active for realm '$REALM'."
