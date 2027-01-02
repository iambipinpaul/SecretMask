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
case "${APICLIENTS-false}" in true|false) ;; *) fail 'apiClients must be a boolean.' ;; esac
case "${MASKANTHROPIC-false}" in
    false) ;;
    true) [ "${APICLIENTS-false}" = true ] || fail 'maskAnthropic requires apiClients.' ;;
    *) fail 'maskAnthropic must be a boolean.' ;;
esac
case "${MODE-preview}" in preview|live) ;; *) fail 'mode must be preview or live.' ;; esac
case "${ALLOWEMPTYSECRETS-true}" in true|false) ;; *) fail 'allowEmptySecrets must be a boolean.' ;; esac
case "${ALLOWREMOVEDSECRETFILES-true}" in true|false) ;; *) fail 'allowRemovedSecretFiles must be a boolean.' ;; esac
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
case "${NATIVEAOT-false}" in
    false) binary="bin/$rid" ;;
    true) binary="bin/$rid-aot" ;;
    *) fail 'nativeAot must be a boolean.' ;;
esac
grep "  $binary\$" checksums.txt | sha256sum -c - || fail "Missing or invalid $binary."
set -- ca-certificates curl util-linux procps python3 "$icu" "$ssl" libstdc++6 zlib1g libgssapi-krb5-2
for dep do
    if ! dpkg-query -W -f='${db:Status-Status}' "$dep" 2>/dev/null | grep -qx installed; then
        export DEBIAN_FRONTEND=noninteractive
        apt-get update
        apt-get install -y --no-install-recommends "$@"
        break
    fi
done
keys=
case "${SMARTMATCHING-false}" in
    false) ;;
    true)
        keys=${SMARTKEYS-}
        if [ -n "$keys" ]; then
            python3 -I - "$keys" <<'PY'
import re, sys
paths = sys.argv[1].split(",")
if (len(sys.argv[1]) > 2048 or len(set(paths)) != len(paths)
        or any(not re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_-]*", s) for p in paths for s in p.split(":"))):
    sys.exit("SecretMask: invalid smartKeys. Use comma-separated setting paths such as Display:Mode.")
PY
        else
            echo "SecretMask: smartKeys is empty. Using strict matching." >&2
        fi ;;
    *) fail 'smartMatching must be a boolean.' ;;
esac
agent_namespace=${AGENTNAMESPACE-}
case "$agent_namespace" in
    -*|*[!a-zA-Z0-9_-]*|mcp|[mM][cC][pP]__*|functions|multi_agent_v1|clock|codex_tui|web|history|notes|memories|goals|permissions|codex_settings)
        fail 'Invalid or reserved agentNamespace.' ;;
esac
[ "${#agent_namespace}" -le 64 ] || fail 'agentNamespace exceeds 64 characters.'
dest=/usr/local/share/secretmask
install -d -m 0755 "$dest" /usr/local/bin
install -m 0755 "$binary" /usr/local/bin/secretmask
install -m 0755 gateway.sh /usr/local/bin/secretmask-gateway
install -m 0755 entrypoint.sh supervise.sh "$dest/"
ln -sfn secretmask-gateway /usr/local/bin/secretmask-preview
install -m 0644 demo.json smart-demo.json verify.py checksums.txt client.sh "$dest/"
# The remote user reads these public options even when the builder uses umask 077.
install_option() {
    printf '%s\n' "$2" | install -m 0644 /dev/stdin "$dest/$1"
}
install_option api-clients "${APICLIENTS-false}"
install_option mask-anthropic "${MASKANTHROPIC-false}"
install_option smart-keys "$keys"
install_option agent-namespace "$agent_namespace"
install_option mode "${MODE-preview}"
install_option allow-empty-secrets "${ALLOWEMPTYSECRETS-true}"
install_option allow-removed-secret-files "${ALLOWREMOVEDSECRETFILES-true}"
install_option configure "${CONFIGURECODEX:-true}"
install_option home "$home"
install_option account "$account"
# Point to a future public certificate. No private keys or tokens are created at build time.
ln -sfn "$home/.local/share/secretmask-preview/state/ca.crt" "$dest/ca.crt"

# sshd starts a fresh environment. Cover login shells and non-interactive SSH
# commands without editing the user's dotfiles or changing system trust.
install -D -m 0644 ssh-ca.sh /etc/profile.d/secretmask.sh
hook='. /etc/profile.d/secretmask.sh'
for rc in /etc/bash.bashrc /etc/zsh/zshenv; do
    [ -f "$rc" ] || continue
    # Debian's bash.bashrc returns early for non-interactive commands.
    grep -Fqx "$hook" "$rc" || sed -i "1i$hook" "$rc"
done
