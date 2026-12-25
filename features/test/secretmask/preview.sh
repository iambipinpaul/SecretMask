#!/usr/bin/env bash
set -euo pipefail
bash runtime.sh "${1:-managed}"
secretmask-preview start
bash ssh-env.sh
python3 -I preview.py
