#!/usr/bin/env bash
# Keep the checkout, registry credentials and source builds outside the container.
set -euo pipefail
cd "$(dirname "$0")"
# Start with an empty home and Docker config. Only the CLI needs the system path.
anonymous() {
    env -i PATH="$PATH" HOME="$root/home" DOCKER_CONFIG="$root/home/.docker" devcontainer "$@"
}
# The runner and the container's non-root user have different UIDs. Keep the
# parent private and mount only a traversable directory with the synthetic test.
root=$(mktemp -d)
install -d -m 0700 "$root/home/.docker"
printf '{"auths":{}}\n' > "$root/home/.docker/config.json"
# GHCR issues a scoped pull token to anonymous clients. No account is supplied.
token=$(curl -qfsS "https://ghcr.io/token?service=ghcr.io&scope=repository:$FEATURE_NAMESPACE:pull" | jq -er .token)
collection="https://ghcr.io/v2/$FEATURE_NAMESPACE"
digest=$(curl -qfsS -H "Authorization: Bearer $token" -H 'Accept: application/vnd.oci.image.manifest.v1+json' \
    "$collection/manifests/latest" | jq -er '.layers | select(length == 1) | .[0].digest')
[[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] || exit 1
curl -qfsSL -H "Authorization: Bearer $token" "$collection/blobs/$digest" -o "$root/collection.json"
echo "${digest#sha256:}  $root/collection.json" | sha256sum -c
# A manual verification resolves the current version from the public collection.
version=$(jq -er '.features | select(length == 1 and .[0].id == "secretmask") | .[0].version' "$root/collection.json")
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && "$version" == "${FEATURE_VERSION:-$version}" ]] || exit 1

for scenario in preview resolute_preview api_clients aot_api_clients live_api_clients resolute_live wait_for_secrets require_secret_files \
    aot_resolute_preview aot_resolute_live aot_strict_live smart_preview aot_smart_preview smart_live; do
    ref="ghcr.io/$FEATURE_NAMESPACE/secretmask:$version"
    # Exercise the README's floating minor tag with both implicit and explicit defaults.
    if [[ "$scenario" == preview || "$scenario" == resolute_preview ]]; then
        ref="ghcr.io/$FEATURE_NAMESPACE/secretmask:${version%.*}"
    fi
    workspace="$root/$scenario"
    install -d -m 0755 "$workspace" "$workspace/.devcontainer"
    install -m 0644 test/secretmask/*.sh test/secretmask/preview.py "$workspace/"
    config="$workspace/.devcontainer/devcontainer.json"
    jq -e --arg scenario "$scenario" --arg ref "$ref" \
        '.[$scenario] | .features = { ($ref): .features.secretmask }' \
        test/secretmask/scenarios.json > "$config"
    image=$(jq -er .image "$config")
    echo "Testing $ref on $image ($scenario) without registry credentials"
    anonymous up --workspace-folder "$workspace" --mount-workspace-git-root false --update-remote-user-uid-default off
    if [[ "$scenario" == preview || "$scenario" == resolute_preview ]]; then
        anonymous exec --workspace-folder "$workspace" secretmask-gateway status | grep -F 'SecretMask preview healthy'
    fi
    anonymous exec --workspace-folder "$workspace" bash "$scenario.sh"
    echo "Installed and tested \`$ref\` from public GHCR without login on \`$image\` ($scenario)." >> "$GITHUB_STEP_SUMMARY"
done
