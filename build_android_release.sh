#!/usr/bin/env bash
# Builds the signed Android release APK for Chute and copies it beside the
# signing keystore as chute-<versionName>.apk and chute.apk.
# CHUTE_ANDROID_KEYS names the directory holding release.p12 and release.password.
set -euo pipefail

S=${CHUTE_ANDROID_KEYS:-${XDG_DATA_HOME:-$HOME/.local/share}/chute-android}
cd "$(dirname "$0")"

version=$(sed -n '0,/^version = /s/^version = "\(.*\)"/\1/p' Cargo.toml)
[ -n "$version" ] || { echo "no version in Cargo.toml" >&2; exit 1; }

mkdir -p "$S"
chmod 700 "$S"

if [ ! -f "$S/release.p12" ]; then
    if [ ! -f "$S/release.password" ]; then
        pw=$(od -An -tx1 -N16 /dev/urandom | tr -d ' \n')
        (umask 077; printf '%s\n' "$pw" > "$S/release.password")
    fi
    chmod 600 "$S/release.password"
    CHUTE_KEYSTORE="$S/release.p12" \
    CHUTE_KEYSTORE_PASSWORD="$(cat "$S/release.password")" \
        nix develop .#android --command sh -c '
            keytool -genkeypair \
                -keystore "$CHUTE_KEYSTORE" \
                -storetype PKCS12 \
                -storepass:env CHUTE_KEYSTORE_PASSWORD \
                -keypass:env CHUTE_KEYSTORE_PASSWORD \
                -alias chute \
                -keyalg RSA \
                -keysize 2048 \
                -validity 10000 \
                -dname "CN=Chute, O=su.is"
        '
    chmod 600 "$S/release.p12"
fi

[ -f "$S/release.password" ] || { echo "missing $S/release.password" >&2; exit 1; }
chmod 600 "$S/release.password"

export CHUTE_KEYSTORE="$S/release.p12"
CHUTE_KEYSTORE_PASSWORD=$(cat "$S/release.password")
export CHUTE_KEYSTORE_PASSWORD

(cd android && nix develop ..#android --command gradle assembleRelease)

apk=android/app/build/outputs/apk/release/app-release.apk
[ -f "$apk" ] || { echo "missing release APK at $apk" >&2; exit 1; }

nix develop .#android --command sh -c '
    if [ -x "$ANDROID_HOME/build-tools/37.0.0/apksigner" ]; then
        "$ANDROID_HOME/build-tools/37.0.0/apksigner" verify --verbose "$1"
    else
        jarsigner -verify "$1"
    fi
' _ "$apk"

out_versioned="$S/chute-$version.apk"
out_latest="$S/chute.apk"
cp "$apk" "$out_versioned"
cp "$apk" "$out_latest"

pub_dir="${CHUTE_ANDROID_PUBLISH_DIR:-/var/lib/chute-android}"
if [ -d "$pub_dir" ] && [ -w "$pub_dir" ]; then
    install -m 0644 "$apk" "$pub_dir/chute-$version.apk"
    install -m 0644 "$apk" "$pub_dir/chute.apk"
    echo "published $pub_dir/chute-$version.apk and $pub_dir/chute.apk"
fi

size=$(stat -c %s "$out_latest")
echo "built $out_versioned and $out_latest ($size bytes)"
