#!/bin/sh
# Container startup can run as root even though lifecycle hooks run as remoteUser.
set -eu
start_gateway() (
    cd /
    assets=/usr/local/share/secretmask
    export CODEX_CA_CERTIFICATE="${CODEX_CA_CERTIFICATE:-$assets/ca.crt}"
    if [ "$(/usr/bin/id -u)" = 0 ]; then
        user=$(/usr/bin/cat "$assets/account")
        export HOME="$(/usr/bin/cat "$assets/home")" USER="$user" LOGNAME="$user"
        exec /usr/bin/setpriv --reuid "$user" --regid "$(/usr/bin/id -g "$user")" --init-groups \
            /usr/local/bin/secretmask-gateway start
    fi
    exec /usr/local/bin/secretmask-gateway start
)
# Keep the container accessible for repairs. The lifecycle hook reports setup errors.
start_gateway || echo 'SecretMask: Startup failed. Run secretmask-gateway start as remoteUser.' >&2
exec "$@"
