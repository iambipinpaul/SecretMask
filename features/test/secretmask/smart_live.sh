#!/usr/bin/env bash
set -euo pipefail
# Only synthetic files in the disposable test container. Never submit a prompt.
bash resolute_live.sh
python3 -I - <<'PY'
from pathlib import Path
processes = []
for name in Path("/proc").glob("[0-9]*/comm"):
    try:
        if name.read_text().strip() == "secretmask":
            processes.append(name.with_name("cmdline").read_bytes().split(b"\0"))
    except FileNotFoundError:
        continue
assert len(processes) == 1
args = processes[0]
assert args[args.index(b"--smart-keys") + 1] == b"Display:Mode"
assert b"--discover" in args and b"--wait-for-secrets" in args
assert b"--allow-empty-secrets" in args
assert b"--allow-removed-secret-files" in args
assert b"--file" not in args and b"--preview" not in args
print("PASS  live gateway uses the selected keys and no preview fixture")
PY
