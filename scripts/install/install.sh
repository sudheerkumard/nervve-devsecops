#!/bin/sh
# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
#
# Fast install for a Linux VM. No source build, and the registry is contacted only when the image is not already on
# the machine, so this finishes in minutes rather than the 30-60 minutes a source build takes.
#
#   sh scripts/install/install.sh                      # light core (API + PostgreSQL), sign-in by email + password
#   PUBLIC_URL=https://devsec.example.com sh scripts/install/install.sh
#   STACK=enterprise sh scripts/install/install.sh     # self-contained stack with bundled Keycloak SSO + MFA
#
# How it gets the image, in order: an offline bundle in ./images/*.tar.gz (docker load), then an image already on the
# machine, then a pull. If none of these works it stops with instructions - it never silently builds from source.
set -eu

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"
VERSION="1.10.0"
IMG="ghcr.io/sudheerkumard/nerve-myelin:${VERSION}"
STACK="${STACK:-$( [ -f .stack ] && cat .stack || echo lite )}"
ENVFILE="config/backend/enterprise.env"
say()  { printf '\n== %s\n' "$1"; }
ok()   { printf '  [ok]   %s\n' "$1"; }
note() { printf '  [note] %s\n' "$1"; }
die()  { printf '  [error] %s\n' "$1" >&2; exit 1; }

if [ "$STACK" = "enterprise" ]; then COMPOSE="docker-compose.enterprise.yml"; else COMPOSE="docker-compose.lite.yml"; fi
dc() { docker compose -f "$COMPOSE" --env-file "$ENVFILE" "$@"; }

say "Checking Docker"
command -v docker >/dev/null 2>&1 || die "Docker is not installed. Install Docker Engine and the Compose plugin, then run this again."
docker info >/dev/null 2>&1 || die "Docker is installed but not running (or this user lacks permission). Start it, or add your user to the 'docker' group."
docker compose version >/dev/null 2>&1 || die "The Docker Compose plugin is missing. Install 'docker-compose-plugin', then run this again."
ok "Docker engine and Compose are available"

say "Secrets"
if [ ! -s "$ENVFILE" ] || ! grep -q '^MYELIN_SESSION_SECRET=.\+' "$ENVFILE" 2>/dev/null; then
  mkdir -p "$(dirname "$ENVFILE")"
  sh scripts/ops/gen-secrets.sh > "$ENVFILE"
  chmod 600 "$ENVFILE"
  ok "generated fresh secrets in $ENVFILE (keep it private; it is git-ignored)"
else
  ok "secrets already present in $ENVFILE"
fi
# The light core needs the public URL users will open. Default to localhost for a quick pilot; a real deployment sets
# it to the HTTPS address of the reverse proxy in front of the API (sign-in cookies need HTTPS in production).
if [ "$STACK" = "lite" ] && ! grep -q '^MYELIN_PUBLIC_URL=' "$ENVFILE"; then
  printf 'MYELIN_PUBLIC_URL=%s\n' "${PUBLIC_URL:-http://localhost:8080}" >> "$ENVFILE"
  note "MYELIN_PUBLIC_URL set to ${PUBLIC_URL:-http://localhost:8080}; set it to your HTTPS address for production."
fi

say "Platform image"
if [ "${1:-}" != "--pull" ] && ls images/*.tar.gz >/dev/null 2>&1; then
  for f in images/*.tar.gz; do note "loading $f"; gunzip -c "$f" | docker load; done
  ok "images loaded from the offline bundle (no registry needed)"
elif docker image inspect "$IMG" >/dev/null 2>&1; then
  ok "using the image already on this machine (no download)"
else
  note "pulling $IMG"
  if ! dc pull >/dev/null 2>&1 || ! docker image inspect "$IMG" >/dev/null 2>&1; then
    die "the platform image is not here and could not be pulled. Do ONE of these, then run this again:
           - unpack an offline bundle so ./images/*.tar.gz is present, or
           - sign in so it can be pulled:  docker login ghcr.io -u sudheerkumard, or
           - build from source (30-60 min): docker compose -f docker-compose.enterprise.yml -f docker-compose.build.yml build"
  fi
  ok "platform image downloaded"
fi

say "Starting ($STACK)"
dc up -d
ok "containers started"

say "Waiting for the API"
URL="http://127.0.0.1:8080/api/health"
[ "$STACK" = "enterprise" ] && URL="https://myelin.localtest.me:8443/api/health"
ready=0
i=0
while [ "$i" -lt 60 ]; do
  if curl -fsSk --max-time 5 "$URL" 2>/dev/null | grep -q '"status"'; then ready=1; break; fi
  sleep 5; i=$((i + 1))
done
[ "$ready" -eq 1 ] || die "the API did not become ready in 5 minutes. Check: docker compose -f $COMPOSE --env-file $ENVFILE logs --tail 60 myelin-api"
ok "API is up"

printf '\nRAT Flea DevSec is running (%s stack).\n' "$STACK"
if [ "$STACK" = "lite" ]; then
  printf '  API: http://127.0.0.1:8080  - put your TLS reverse proxy in front of it and open your HTTPS address.\n'
  printf '  Sign-in: email + password (register the first account), or add your OIDC provider in config/backend/identity-providers.yaml.\n'
else
  printf '  Console: https://myelin.localtest.me:8443  (bundled Keycloak SSO + MFA)\n'
fi
printf '  Stop:   docker compose -f %s --env-file %s down\n' "$COMPOSE" "$ENVFILE"
