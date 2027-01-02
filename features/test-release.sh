#!/usr/bin/env bash
# Exercise publication checks without a registry, a token, or real packages.
set -euo pipefail
cd "$(dirname "$0")/.."
script=$PWD/features/check-release.sh
manifest=features/src/secretmask/devcontainer-feature.json

# Check the quickstarts against the configurations we install in CI.
first_example() {
    awk '/^```json$/ {show=1; next} show && /^```$/ {exit} show' "$1"
}
first_example features/README.md |
    jq -er --argjson live "$(first_example README.md)" --argjson clients "$(first_example docs/clients.md)" \
        --slurpfile manifest "$manifest" --slurpfile scenarios features/test/secretmask/scenarios.json '
        ($manifest[0].options | map_values(.default)) as $defaults |
        $scenarios[0].resolute_preview as $preview |
        "ghcr.io/iambipinpaul/secretmask-features/secretmask:0.1" as $ref |
        if $live != {features: {($ref): {mode: "live", nativeAot: true}}} then error("Expected the minimal live Native AOT example")
        elif ($defaults + $live.features[$ref]) != ($defaults + $scenarios[0].aot_resolute_live.features.secretmask) then error("README differs from the live scenario")
        elif $clients.features != { ($ref): ($scenarios[0].api_clients.features.secretmask + {mode: "preview"}) } then error("Client guide differs from the API preview scenario")
        elif .features != { ($ref): $defaults } then error("Feature guide must show all default values")
        elif . != ($preview | .features = { ($ref): .features.secretmask }) then error("Feature guide differs from the .NET preview scenario")
        else "Live and preview examples match the container tests" end'

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/$(dirname "$manifest")"
cp "$manifest" "$tmp/$manifest"
cd "$tmp"
export RUNNER_TEMP="$tmp" GITHUB_OUTPUT="$tmp/outputs" GITHUB_REPOSITORY=iambipinpaul/SecretMask
export GITHUB_REF=refs/heads/main GITHUB_EVENT_NAME=push GITHUB_RUN_NUMBER=100
export FEATURE_NAMESPACE=iambipinpaul/secretmask-features
export STATE=previous OLD_VISIBILITY OLD_HASH PUBLIC_HASH

# Stub only the read-only endpoints used by check-release.sh.
gh() {
    [[ "$1" == api ]] || return 1
    case "$2" in
        repos/iambipinpaul/SecretMask) echo "${REPO_VISIBILITY:-public}" ;;
        */secretmask|*/secretmask%2Fsecretmask)
            echo "${OLD_VISIBILITY:-private}" ;;
        */secretmask/versions|*/secretmask%2Fsecretmask/versions)
            printf '0.1.15\t%s\n' "${OLD_HASH:-original}" ;;
        */secretmask-features|*/secretmask-features%2Fsecretmask)
            if [[ $STATE == absent ]]; then return 1; fi
            if [[ $STATE == staged ]]; then echo private; else echo public; fi ;;
        */secretmask-features%2Fsecretmask/versions)
            printf '0.1.99\t%s\n' "${PUBLIC_HASH:-prior}"
            if [[ $STATE == released || $STATE == stale ]]; then
                printf '0.1.100\tcurrent\n0.1\t%s\n' "${ALIAS_HASH:-current}"
            fi
            if [[ $STATE == stale ]]; then printf '0.1.101\tnewer\n'; fi ;;
        *) echo "Unexpected API request" >&2; return 1 ;;
    esac
}
export -f gh
check() { bash "$script" "$1"; }
reject() {
    if check "$1" >/dev/null 2>&1; then
        echo "Unexpected success: $2" >&2
        exit 1
    fi
}

check prepare
jq -e '.version == "0.1.100"' "$manifest" >/dev/null
grep -qx 'version=0.1.100' "$GITHUB_OUTPUT"
check before
grep -qx 'publish=true' "$GITHUB_OUTPUT"
STATE=previous reject after 'new tag missing'
STATE=released OLD_HASH=moved reject after 'legacy tag moved'
STATE=released PUBLIC_HASH=moved reject after 'earlier public tag moved'
STATE=released ALIAS_HASH=old reject after 'minor alias missed release'
STATE=released check after

: > "$GITHUB_OUTPUT"
STATE=released check before
grep -qx 'publish=false' "$GITHUB_OUTPUT"
STATE=stale reject before 'older run would roll back the collection'
STATE=staged reject before 'private destination'
STATE=absent reject before 'missing destination'
FEATURE_NAMESPACE=iambipinpaul/secretmask reject before 'old namespace'
FEATURE_NAMESPACE='' reject before 'empty namespace'
GITHUB_REPOSITORY=other/SecretMask reject before 'fork'
GITHUB_REF=refs/heads/topic reject before 'wrong branch'
GITHUB_EVENT_NAME=pull_request reject before 'pull request'
GITHUB_EVENT_NAME=workflow_dispatch OPERATION=test reject before 'manual test'
GITHUB_EVENT_NAME=workflow_dispatch OPERATION=verify reject before 'manual verification'
GITHUB_EVENT_NAME=workflow_dispatch OPERATION=publish check before
REPO_VISIBILITY=private reject before 'private repository'
OLD_VISIBILITY=public reject before 'legacy package visibility changed'
GITHUB_RUN_NUMBER=101 reject before 'untested version'
GITHUB_RUN_NUMBER=invalid reject prepare 'invalid run number'
echo "Release checks passed."
