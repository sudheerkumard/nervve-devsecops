# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
# Turn on the RAT Flea DevSec sign-in theme for an existing Keycloak realm. New installations get it from
# deploy/keycloak/myelin-realm.json; Keycloak only imports that file once, so existing ones need this one-off step.
# Usage (from the repository folder):  .\scripts\windows\set-login-theme.ps1
param([string]$EnvFile = "config/backend/enterprise.env", [string]$Realm = "myelin", [string]$Theme = "ratflea")
$ErrorActionPreference = "Stop"
$vars = @{}
Get-Content $EnvFile | Where-Object { $_ -match '^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$' } |
  ForEach-Object { $vars[$Matches[1]] = $Matches[2].Trim().Trim('"').Trim("'") }
$user = if ($vars["KEYCLOAK_ADMIN_USER"]) { $vars["KEYCLOAK_ADMIN_USER"] } else { "kcadmin" }
$pw = $vars["KEYCLOAK_ADMIN_PASSWORD"]
if (-not $pw) { throw "KEYCLOAK_ADMIN_PASSWORD is not set in $EnvFile" }
$dc = @("compose", "-f", "docker-compose.enterprise.yml", "--env-file", $EnvFile)
$kc = @("exec", "-T", "keycloak", "/opt/keycloak/bin/kcadm.sh")
docker @dc @kc config credentials --server http://localhost:8080 --realm master --user $user --password $pw --config /tmp/kcadm.config
docker @dc @kc update "realms/$Realm" -s "loginTheme=$Theme" --config /tmp/kcadm.config
docker @dc exec -T keycloak rm -f /tmp/kcadm.config
Write-Host "Login theme '$Theme' is active for realm '$Realm'. Open the console and sign in to see it."
