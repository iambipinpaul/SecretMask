#!/usr/bin/env bash
set -euo pipefail
test "$(cat /usr/local/share/secretmask/agent-namespace)" = team_agents
bash smart_preview.sh aot
