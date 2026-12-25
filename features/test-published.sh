#!/usr/bin/env bash
# Keep the checkout, registry credentials and source builds outside the container.
set -euo pipefail
cd "$(dirname "$0")"
version=$(jq -er .version src/secretmask/devcontainer-feature.json)
ref="ghcr.io/$FEATURE_NAMESPACE/secretmask:$version"
# The runner and the container's non-root user have different UIDs. Keep the
# parent private and mount only a traversable directory with the synthetic test.
workspace="$(mktemp -d)/workspace"
install -d -m 0755 "$workspace" "$workspace/.devcontainer"
install -m 0644 test/secretmask/preview.py "$workspace/preview.py"
jq -n --arg ref "$ref" '{
    image: "mcr.microsoft.com/devcontainers/base:ubuntu-24.04",
    remoteUser: "vscode",
    features: { ($ref): {} },
    waitFor: "postStartCommand"
}' > "$workspace/.devcontainer/devcontainer.json"
echo "Testing $ref with read-only access"
devcontainer up --workspace-folder "$workspace" --mount-workspace-git-root false --update-remote-user-uid-default off
unset GITHUB_TOKEN
devcontainer exec --workspace-folder "$workspace" python3 -I preview.py
echo "Installed and tested \`$ref\` from private GHCR." >> "$GITHUB_STEP_SUMMARY"
