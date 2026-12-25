#!/usr/bin/env bash
# The Dev Containers action publishes both the Feature and a collection manifest.
set -euo pipefail
if [[ ${1:-} != before && ${1:-} != after ]]; then
    echo "Usage: $0 before|after" >&2
    exit 2
fi
if [[ "$FEATURE_NAMESPACE" != "iambipinpaul/secretmask" ||
      "$GITHUB_REPOSITORY" != "iambipinpaul/SecretMask" ||
      "$(gh api "repos/$GITHUB_REPOSITORY" --jq .visibility)" != private ]]; then
    echo "::error::Releases require the private SecretMask repository and its own namespace."
    exit 1
fi
body=$(mktemp)
trap 'rm -f "$body"' EXIT
for name in secretmask secretmask/secretmask; do
    encoded=$(jq -rn --arg name "$name" '$name | @uri')
    for attempt in 1 2 3 4 5; do
        status=$(curl -sS --retry 3 --output "$body" --write-out "%{http_code}" \
            -H "Authorization: Bearer $GH_TOKEN" -H 'Accept: application/vnd.github+json' \
            "https://api.github.com/users/iambipinpaul/packages/container/$encoded")
        if [[ $status == 404 && $1 == after && $attempt -lt 5 ]]; then
            sleep 4
            continue
        fi
        break
    done
    if [[ $status == 404 && $1 == before ]]; then
        # GHCR creates new packages as private. Inaccessible packages cannot be overwritten.
        echo "$name has no visible existing package."
        continue
    fi
    if [[ $status != 200 ]] || ! jq -e --arg name "$name" \
        '.name == $name and .visibility == "private"' "$body" >/dev/null; then
        echo "::error::Could not confirm private visibility for $name (HTTP $status)."
        exit 1
    fi
    echo "Confirmed private package: $name"
done
