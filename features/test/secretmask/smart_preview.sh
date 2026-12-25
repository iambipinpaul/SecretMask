#!/usr/bin/env bash
set -euo pipefail
EXPECT_SMART=true bash preview.sh "${1:-managed}"
