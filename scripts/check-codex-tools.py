"""Compare Git tree JSON from a reviewed Codex commit and an upstream release."""
import json
from pathlib import Path
import sys

# Include new handlers and extensions as well as the files declaring today's
# tools. A changed source file is a prompt for review, never a policy update.
PREFIXES = ("core/src/tools/", "tools/src/", "code-mode/src/", "ext/")
FILES = {
    "core/src/config/mod.rs", "protocol/src/models.rs", "protocol/src/tool_name.rs",
    "protocol/src/dynamic_tools.rs", "tui/src/dynamic_tools.rs",
    "codex-api/src/search.rs", "models-manager/models.json",
}
REQUIRED = {"core/src/tools/handlers/multi_agents_spec.rs", "protocol/src/tool_name.rs"}


def definitions(snapshot):
    if snapshot.get("truncated") is not False:
        raise ValueError("Incomplete Codex tree. Review the upstream revision manually.")
    result = {}
    for item in snapshot["tree"]:
        if item["type"] != "blob" or not item["path"].startswith("codex-rs/"):
            continue
        path = item["path"].removeprefix("codex-rs/")
        if path in FILES or (path.startswith(PREFIXES) and path.endswith(".rs")
                             and "/tests/" not in path and not path.endswith("tests.rs")):
            result[path] = item["sha"]
    if not REQUIRED.issubset(result):
        raise ValueError("Codex tool layout changed. Review the tool sources and update the audit.")
    return result


def main():
    if len(sys.argv) != 3:
        raise SystemExit("Usage: check-codex-tools.py REVIEWED_TREE.json RELEASE_TREE.json")
    base, current = (definitions(json.loads(Path(p).read_text())) for p in sys.argv[1:])
    changed = sorted(path for path in base.keys() | current.keys() if base.get(path) != current.get(path))
    if changed:
        for path in changed:
            print("Review", json.dumps(path))
        raise SystemExit("Check tool names, namespaces, optional arguments and protected data before updating the reviewed commit.")
    print(f"No drift across {len(base)} tracked Codex source files.")


if __name__ == "__main__":
    main()
