#!/usr/bin/env bash
set -euo pipefail
secretmask-preview start
python3 -I preview.py
