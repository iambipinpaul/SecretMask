#!/usr/bin/env bash
set -euo pipefail
. /etc/os-release
test "$ID:$VERSION_ID" = ubuntu:26.04
secretmask-preview status
bash manual.sh
