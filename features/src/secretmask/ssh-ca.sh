# Sourced by Bash and Zsh. Keep SSH command output clean.
if [ -n "${SSH_CONNECTION:-}" ] && [ -z "${CODEX_CA_CERTIFICATE:-}" ] &&
   [ -r /usr/local/share/secretmask/ca.crt ] &&
   [ "$(/usr/bin/id -un)" = "$(/usr/bin/cat /usr/local/share/secretmask/account)" ]; then
    export CODEX_CA_CERTIFICATE=/usr/local/share/secretmask/ca.crt
fi
