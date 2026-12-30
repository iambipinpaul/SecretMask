#!/bin/bash
# gateway.sh supplies the private working directory, locked fd 8 and validated arguments.
set -eu
stop() {
    if [[ -n ${child:-} ]]; then
        kill -TERM "$child" 2>/dev/null || :
        wait "$child" || :
    fi
    exit 0
}
trap stop TERM INT
delay=1
while true; do
    # If a prior supervisor died alone, wait for its orphaned gateway to exit.
    # A blocked store scan (HTTP 503) is never a reason to forget loaded values.
    SECONDS=0
    flock --no-fork gateway.lock "$@" 8>&- &
    child=$!
    wait "$child" || :
    child=
    if (( SECONDS >= 60 )); then delay=1; fi
    sleep "$delay" 8>&- &
    child=$!
    wait "$child" || :
    child=
    delay=$((delay < 16 ? delay * 2 : 30))
done
