#!/usr/bin/env bash
# Reproduce sshd's fresh environment independently of Dev Container containerEnv.
set -euo pipefail
ssh_env=(env -u CODEX_CA_CERTIFICATE SHLVL=0 SSH_CLIENT='127.0.0.1 4040 2222' SSH_CONNECTION='127.0.0.1 4040 127.0.0.1 2222')
for shell in bash zsh; do
    for flags in -lc -c; do
        "${ssh_env[@]}" "$shell" "$flags" '
            test "$CODEX_CA_CERTIFICATE" = /usr/local/share/secretmask/ca.crt &&
            test -r "$CODEX_CA_CERTIFICATE" &&
            printenv CODEX_CA_CERTIFICATE >/dev/null'
    done
    "${ssh_env[@]}" CODEX_CA_CERTIFICATE=/existing.pem "$shell" -lc 'test "$CODEX_CA_CERTIFICATE" = /existing.pem'
    env -u SSH_CLIENT -u SSH_CONNECTION -u CODEX_CA_CERTIFICATE "$shell" -lc 'test -z "${CODEX_CA_CERTIFICATE:-}"'
    echo "PASS  SSH certificate environment for $shell"
done
