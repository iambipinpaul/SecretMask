#!/usr/bin/env bash
set -euo pipefail
secretmask-preview start
bash ssh-env.sh
python3 -I preview.py
