#!/bin/sh
# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
#
# Make an offline install bundle for a customer VM. Run this on a machine that already has the platform image (after
# one `docker pull`, or a `-Build`). It saves every image the stack needs into one tarball, so the customer VM needs
# no registry access and never compiles anything: they copy the bundle over, `docker load`, and start.
#
#   sh scripts/install/make-offline-bundle.sh                # light-core images (API, PostgreSQL)
#   STACK=enterprise sh scripts/install/make-offline-bundle.sh   # add Keycloak, Caddy, Alpine
#   EXTRAS="vault dast" sh scripts/install/make-offline-bundle.sh # also OpenBao and OWASP ZAP
#
# Output: dist/rat-flea-devsec-<version>-<stack>.tar.gz  (images) plus the compose files, env example and installer.
set -eu

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"
VERSION="1.10.0"
STACK="${STACK:-lite}"
IMG="ghcr.io/sudheerkumard/nerve-myelin:${VERSION}"

# Core images, by stack. The platform image carries the scanners, so nothing is compiled on the customer VM.
IMAGES="$IMG postgres:16-alpine"
if [ "$STACK" = "enterprise" ]; then
  IMAGES="$IMAGES quay.io/keycloak/keycloak:26.0 caddy:2-alpine alpine:3.24"
fi
for e in ${EXTRAS:-}; do
  case "$e" in
    vault) IMAGES="$IMAGES openbao/openbao:2.7.3" ;;
    dast)  IMAGES="$IMAGES ghcr.io/zaproxy/zaproxy:stable" ;;
    *) echo "unknown extra '$e' (use: vault dast)" >&2; exit 2 ;;
  esac
done

echo "== Checking the images are present locally"
missing=""
for i in $IMAGES; do
  if ! docker image inspect "$i" >/dev/null 2>&1; then missing="$missing $i"; fi
done
if [ -n "$missing" ]; then
  echo "These images are not on this machine yet:$missing" >&2
  echo "Pull or build them first, for example:" >&2
  echo "  docker login ghcr.io -u sudheerkumard && docker pull $IMG" >&2
  echo "  docker pull postgres:16-alpine   # and any others listed above" >&2
  exit 1
fi

OUT="dist"
mkdir -p "$OUT"
TAR="$OUT/rat-flea-devsec-${VERSION}-${STACK}-images.tar"
echo "== Saving images ($STACK): $IMAGES"
docker save -o "$TAR" $IMAGES
gzip -f "$TAR"
echo "  images -> ${TAR}.gz ($(du -h "${TAR}.gz" | cut -f1))"

echo "== Writing the bundle (compose, env example, installer)"
BUNDLE="$OUT/rat-flea-devsec-${VERSION}-${STACK}"
rm -rf "$BUNDLE"; mkdir -p "$BUNDLE/images" "$BUNDLE/config/backend" "$BUNDLE/deploy" "$BUNDLE/scripts/install" "$BUNDLE/scripts/ops"
mv "${TAR}.gz" "$BUNDLE/images/"
cp docker-compose.lite.yml docker-compose.enterprise.yml "$BUNDLE/"
cp -a deploy/compose "$BUNDLE/deploy/"
[ "$STACK" = "enterprise" ] && cp -a deploy/keycloak "$BUNDLE/deploy/" 2>/dev/null || true
cp config/backend/enterprise.env.example "$BUNDLE/config/backend/"
cp config/backend/identity-providers.yaml "$BUNDLE/config/backend/" 2>/dev/null || true
cp scripts/install/install.sh "$BUNDLE/scripts/install/"
cp scripts/ops/gen-secrets.sh "$BUNDLE/scripts/ops/"
printf '%s\n' "$STACK" > "$BUNDLE/.stack"

TARBALL="$OUT/rat-flea-devsec-${VERSION}-${STACK}.tar.gz"
tar -C "$OUT" -czf "$TARBALL" "$(basename "$BUNDLE")"
rm -rf "$BUNDLE"
echo
echo "Bundle ready: $TARBALL ($(du -h "$TARBALL" | cut -f1))"
echo "On the customer VM:"
echo "  tar -xzf $(basename "$TARBALL") && cd rat-flea-devsec-${VERSION}-${STACK}"
echo "  sh scripts/install/install.sh"
