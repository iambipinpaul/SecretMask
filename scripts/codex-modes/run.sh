#!/usr/bin/env bash
# The source container provides only the CLI executable and the image ID.
set -euo pipefail
cd "$(dirname "$0")/../.."
container=${1:?Pass the name of a trusted Linux Dev Container}
cli=${2:-/home/vscode/.local/bin/codex}
[[ "$cli" == /*/codex ]] || { echo 'Expected an absolute path ending in /codex.' >&2; exit 2; }
image=$(docker container inspect --format '{{.Image}}' "$container")
docker cp -L "$container:$cli" - | docker run --rm -i --pull never --network none --user vscode \
    --mount "type=bind,source=$PWD/src,target=/source,readonly" \
    --mount "type=bind,source=$PWD/scripts/codex-modes,target=/check,readonly" \
    --entrypoint /bin/bash "$image" -ec '
        mkdir /tmp/app
        tar -xf - -C /tmp/app
        export PATH="/tmp/app:$PATH"
        codex --version
        python3 -I -u /check/check.py
    '
