#!/usr/bin/env bash
# Keep the checkout, registry credentials and source builds outside the container.
set -euo pipefail
cd "$(dirname "$0")"
version=$(jq -er .version src/secretmask/devcontainer-feature.json)
ref="ghcr.io/$FEATURE_NAMESPACE/secretmask:$version"
# The runner and the container's non-root user have different UIDs. Keep the
# parent private and mount only a traversable directory with the synthetic test.
root=$(mktemp -d)
for scenario in preview resolute_preview resolute_live wait_for_secrets require_secret_files \
    aot_resolute_preview aot_resolute_live aot_strict_live smart_preview aot_smart_preview smart_live; do
    workspace="$root/$scenario"
    install -d -m 0755 "$workspace" "$workspace/.devcontainer"
    install -m 0644 test/secretmask/*.sh test/secretmask/preview.py "$workspace/"
    config="$workspace/.devcontainer/devcontainer.json"
    jq -e --arg scenario "$scenario" --arg ref "$ref" \
        '.[$scenario] | .features = { ($ref): .features.secretmask }' \
        test/secretmask/scenarios.json > "$config"
    image=$(jq -er .image "$config")
    echo "Testing $ref on $image ($scenario) with read-only access"
    devcontainer up --workspace-folder "$workspace" --mount-workspace-git-root false --update-remote-user-uid-default off
    env -u GITHUB_TOKEN devcontainer exec --workspace-folder "$workspace" bash "$scenario.sh"
    echo "Installed and tested \`$ref\` from private GHCR on \`$image\` ($scenario)." >> "$GITHUB_STEP_SUMMARY"
done
