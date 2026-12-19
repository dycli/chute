#!/usr/bin/env bash
# Builds ready-to-load browser extension packages for:
# - Ladybird 2026.51+ & Firefox / LibreWolf / Zen (MV2 .xpi using background.scripts)
# - Brave / Chrome / Chromium (MV3 .zip using sw.js service worker)
set -euo pipefail

cd "$(dirname "$0")"
mkdir -p dist

SHARED=(compat.js crypto.js background.js content.js passkey-bridge.js popup.html popup.js icons)

build_pkg() {
  local manifest="$1"
  local out="$2"
  local tmp
  tmp=$(mktemp -d)
  cp "$manifest" "$tmp/manifest.json"
  for item in "${SHARED[@]}"; do
    cp -r "$item" "$tmp/"
  done
  if [ "$manifest" = "manifest.json" ]; then
    cp sw.js "$tmp/"
  else
    cp inject-bridge.js "$tmp/"
  fi
  rm -f "$out"
  python3 -c "
import os, zipfile, sys
src, dst = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(dst, 'w', zipfile.ZIP_DEFLATED) as zf:
    for root, _, files in os.walk(src):
        for fn in sorted(files):
            fp = os.path.join(root, fn)
            zf.write(fp, os.path.relpath(fp, src))
" "$tmp" "$out"
  rm -rf "$tmp"
  echo "built $out ($(stat -c %s "$out") bytes)"
}

build_pkg manifest.firefox.json dist/chute-vault-ladybird-firefox.xpi
build_pkg manifest.json dist/chute-vault-chromium.zip
