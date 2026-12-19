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

VERSION=$(python3 -c "import json; print(json.load(open('manifest.json'))['version'])")
node ./pack_crx3.mjs dist/chute-vault-chromium.zip dist/chute-vault-ladybird-firefox.xpi "$VERSION" dist

pub_dir="${CHUTE_EXT_PUBLISH_DIR:-/var/lib/chute-extension}"
if [ -d "$pub_dir" ] && [ -w "$pub_dir" ]; then
  install -m 0644 dist/chute-vault.crx "$pub_dir/chute-vault.crx"
  install -m 0644 "dist/chute-vault-${VERSION}.crx" "$pub_dir/chute-vault-${VERSION}.crx"
  install -m 0644 dist/chute-vault-chromium.zip "$pub_dir/chute-vault-chromium.zip"
  install -m 0644 dist/chute-vault-ladybird-firefox.xpi "$pub_dir/chute-vault-ladybird-firefox.xpi"
  install -m 0644 "dist/chute-vault-${VERSION}.xpi" "$pub_dir/chute-vault-${VERSION}.xpi"
  install -m 0644 dist/update.xml "$pub_dir/update.xml"
  install -m 0644 dist/updates.json "$pub_dir/updates.json"
  install -m 0644 dist/version.json "$pub_dir/version.json"
  install -m 0644 dist/extension-id.txt "$pub_dir/extension-id.txt"
  echo "published extension artifacts to $pub_dir"
fi
