# Sourced by Bash and Zsh. Outside SSH, only recover an initialized container
# in an interactive shell (including Rider's login shell probe).
if [ -z "${SSH_CONNECTION:-}" ]; then
    case $- in *i*) ;; *) return 0 ;; esac
    [ -r /usr/local/share/secretmask/ca.crt ] || return 0
fi
[ "$(/usr/bin/id -un)" = "$(/usr/bin/cat /usr/local/share/secretmask/account)" ] || return 0
if [ -n "${SSH_CONNECTION:-}" ] && [ -z "${CODEX_CA_CERTIFICATE:-}" ]; then
    export CODEX_CA_CERTIFICATE=/usr/local/share/secretmask/ca.crt
fi
# Avoid reinitializing state or scanning stores on every SSH command.
if [ ! -e "$HOME/.local/share/secretmask-preview/supervisor.lock" ] ||
   /usr/bin/flock -n "$HOME/.local/share/secretmask-preview/supervisor.lock" /usr/bin/true; then
    /usr/local/bin/secretmask-gateway start </dev/null >/dev/null 2>&1 || :
fi
