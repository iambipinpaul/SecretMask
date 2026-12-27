#!/usr/bin/env bash
# Exercise publication checks without a registry, a token, or real packages.
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export RUNNER_TEMP="$tmp" GITHUB_REPOSITORY=iambipinpaul/SecretMask
export GITHUB_REF=refs/heads/main GITHUB_EVENT_NAME=workflow_dispatch
export FEATURE_NAMESPACE=iambipinpaul/secretmask-features
export VERSION STATE OLD_VISIBILITY OLD_HASH PUBLIC_HASH
VERSION=$(jq -er .version features/src/secretmask/devcontainer-feature.json)

# Stub only the read-only endpoints used by check-release.sh.
gh() {
    [[ "$1" == api ]] || return 1
    case "$2" in
        repos/iambipinpaul/SecretMask) echo public ;;
        */secretmask|*/secretmask%2Fsecretmask)
            echo "${OLD_VISIBILITY:-private}" ;;
        */secretmask/versions|*/secretmask%2Fsecretmask/versions)
            printf '0.1.15\t%s\n' "${OLD_HASH:-original}" ;;
        */secretmask-features|*/secretmask-features%2Fsecretmask)
            if [[ ${STATE:-new} == new ]]; then
                echo 'gh: Not Found (HTTP 404)' >&2
                return 1
            fi
            if [[ $STATE == staged ]]; then echo private; else echo public; fi ;;
        */secretmask-features%2Fsecretmask/versions)
            if [[ $STATE != staged ]]; then
                printf '0.1.15\t%s\n' "${PUBLIC_HASH:-prior}"
            fi
            if [[ $STATE == released || $STATE == staged ]]; then
                printf '%s\tcurrent\n' "$VERSION"
            fi ;;
        *) echo "Unexpected API request" >&2; return 1 ;;
    esac
}
export -f gh
check() { bash features/check-release.sh "$1"; }
reject() {
    if check "$1" >/dev/null 2>&1; then
        echo "Unexpected success: $2" >&2
        exit 1
    fi
}
check before
STATE=staged check after
STATE=staged reject before 'unrelated private destination'
FEATURE_NAMESPACE=iambipinpaul/secretmask reject before 'old namespace'
FEATURE_NAMESPACE='' reject before 'empty namespace'
GITHUB_REPOSITORY=other/SecretMask reject before 'fork'
GITHUB_REF=refs/heads/topic reject before 'wrong branch'
GITHUB_EVENT_NAME=push reject before 'automatic publication'
OLD_VISIBILITY=public reject before 'legacy package visibility changed'
STATE=released reject before 'reused public version'
STATE=previous check before
STATE=previous reject after 'new tag missing'
STATE=released OLD_HASH=moved reject after 'legacy tag moved'
STATE=released PUBLIC_HASH=moved reject after 'earlier public tag moved'
STATE=released check after
echo "Release checks passed."
