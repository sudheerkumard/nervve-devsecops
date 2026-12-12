#!/usr/bin/env bash
# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
#
# Time from nothing to a first scan result, stage by stage, in a clean virtual environment.
#   scripts/ops/quickstart-timing.sh [folder-to-scan]        default: the bundled sample, demo/vulnerable-app
#   FULL=1 scripts/ops/quickstart-timing.sh                  also run installed third-party scanners
# Prints one line per stage and a total. Publish the number together with the machine and network it was measured on.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
TARGET="${1:-$ROOT/demo/vulnerable-app}"
WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT
now() { date +%s.%N; }
secs() { awk -v a="$1" -v b="$2" 'BEGIN { printf "%.0f", b - a }'; }

t0=$(now)
python3 -m venv "$WORK/venv"
t1=$(now)
"$WORK/venv/bin/pip" install --quiet --disable-pip-version-check "$ROOT"
t2=$(now)
( cd "$WORK" && "$WORK/venv/bin/myelin" quickstart "$TARGET" ${FULL:+--full} --report "$WORK/first-report.html" >"$WORK/out.txt" 2>&1 ) || true
t3=$(now)
[ -s "$WORK/first-report.html" ] || { echo "no report was written; output follows"; cat "$WORK/out.txt"; exit 1; }

echo "Stage                         Seconds"
echo "Create environment            $(secs "$t0" "$t1")"
echo "Install RAT Flea DevSec       $(secs "$t1" "$t2")"
echo "First scan and report         $(secs "$t2" "$t3")"
echo "Total                         $(secs "$t0" "$t3")"
echo
echo "Scanned: $TARGET"
echo "Machine: $(nproc) CPU core(s), $(python3 --version)"
