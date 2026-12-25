#!/usr/bin/env bash
set -euo pipefail
bash runtime.sh "${1:-managed}"
. /etc/os-release
test "$ID:$VERSION_ID" = ubuntu:26.04
dpkg-query -W libicu78 libssl3t64
bash ssh-env.sh
python3 -I preview.py
