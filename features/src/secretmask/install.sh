#!/bin/sh
set -eu
cd "$(dirname "$0")"
fail() { printf '%s\n' "SecretMask: $*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || fail 'Feature installation requires a root image build step.'
account=${_REMOTE_USER:-}
[ -n "$account" ] && [ "$(id -u "$account")" != 0 ] || fail 'Choose a non-root remoteUser such as vscode.'
home=$(getent passwd "$account" | cut -d: -f6)
case "$home" in /home/*) ;; *) fail 'Expected a development account under /home.' ;; esac
case "${CONFIGURECODEX:-true}" in true|false) ;; *) fail 'configureCodex must be a boolean.' ;; esac
. /etc/os-release
case "$ID:$VERSION_ID" in
    ubuntu:24.04) icu=libicu74; ssl=libssl3t64 ;;
    ubuntu:26.04) icu=libicu78; ssl=libssl3t64 ;;
    debian:12) icu=libicu72; ssl=libssl3 ;;
    debian:13) icu=libicu76; ssl=libssl3t64 ;;
    *) fail 'Use Ubuntu 24.04/26.04 or Debian 12/13 with glibc.' ;;
esac
case "$(dpkg --print-architecture)" in
    amd64) rid=linux-x64 ;;
    arm64) rid=linux-arm64 ;;
    *) fail 'Unsupported CPU. Use x86-64 or ARM64.' ;;
esac
grep "  bin/$rid\$" checksums.txt | sha256sum -c -
set -- ca-certificates curl util-linux procps python3 "$icu" "$ssl" libstdc++6 zlib1g libgssapi-krb5-2
for dep do
    if ! dpkg-query -W -f='${db:Status-Status}' "$dep" 2>/dev/null | grep -qx installed; then
        export DEBIAN_FRONTEND=noninteractive
        apt-get update
        apt-get install -y --no-install-recommends "$@"
        break
    fi
done
dest=/usr/local/share/secretmask
install -d -m 0755 "$dest" /usr/local/bin
install -m 0755 "bin/$rid" /usr/local/bin/secretmask
install -m 0755 preview.sh /usr/local/bin/secretmask-preview
install -m 0644 demo.json verify.py "$dest/"
printf '%s\n' "${CONFIGURECODEX:-true}" > "$dest/configure"
printf '%s\n' "$home" > "$dest/home"
# Point to a future public certificate. No private keys or tokens are created at build time.
ln -sfn "$home/.local/share/secretmask-preview/state/ca.crt" "$dest/ca.crt"
