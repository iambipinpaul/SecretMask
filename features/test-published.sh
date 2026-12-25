#!/usr/bin/env bash
# Keep the checkout, registry credentials and source builds outside the container.
set -euo pipefail
cd "$(dirname "$0")"
version=$(jq -er .version src/secretmask/devcontainer-feature.json)
ref="ghcr.io/$FEATURE_NAMESPACE/secretmask:$version"
# The runner and the container's non-root user have different UIDs. Keep the
# parent private and mount only a traversable directory with the synthetic test.
root=$(mktemp -d)
for scenario in preview resolute_preview resolute_live; do
    workspace="$root/$scenario"
    install -d -m 0755 "$workspace" "$workspace/.devcontainer"
    install -m 0644 test/secretmask/{preview.py,ssh-env.sh,resolute_live.sh} "$workspace/"
    config="$workspace/.devcontainer/devcontainer.json"
    jq -e --arg scenario "$scenario" --arg ref "$ref" \
        '.[$scenario] | .features = { ($ref): .features.secretmask }' \
        test/secretmask/scenarios.json > "$config"
    image=$(jq -er .image "$config")
    echo "Testing $ref on $image ($scenario) with read-only access"
    devcontainer up --workspace-folder "$workspace" --mount-workspace-git-root false --update-remote-user-uid-default off
    if [[ $scenario == resolute_live ]]; then
        env -u GITHUB_TOKEN devcontainer exec --workspace-folder "$workspace" bash resolute_live.sh
    else
        env -u GITHUB_TOKEN devcontainer exec --workspace-folder "$workspace" bash ssh-env.sh
        env -u GITHUB_TOKEN devcontainer exec --workspace-folder "$workspace" python3 -I preview.py
    fi
    echo "Installed and tested \`$ref\` from private GHCR on \`$image\` ($scenario)." >> "$GITHUB_STEP_SUMMARY"
done
