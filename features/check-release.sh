#!/usr/bin/env bash
# Publication is limited to the dedicated collection. Never fall back to the repo name.
set -euo pipefail
case "${1:-}" in before|after) ;; *) exit 2 ;; esac
if [[ "$FEATURE_NAMESPACE" != iambipinpaul/secretmask-features ||
      "$GITHUB_REPOSITORY" != iambipinpaul/SecretMask ||
      "$GITHUB_REF" != refs/heads/main || "$GITHUB_EVENT_NAME" != workflow_dispatch ||
      "$(gh api "repos/$GITHUB_REPOSITORY" --jq .visibility)" != public ]]; then
    echo "::error::Expected the public SecretMask repository, main branch and public Feature namespace."
    exit 1
fi

manifest=features/src/secretmask/devcontainer-feature.json
version=$(jq -er 'select(.id == "secretmask" and (has("legacyIds") | not)) | .version' "$manifest")
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || exit 1
base=users/iambipinpaul/packages/container
snapshot="$RUNNER_TEMP/secretmask"
tags() {
    gh api "$base/$1/versions" --paginate \
        --jq '.[] | .name as $digest | .metadata.container.tags[] | [., $digest] | @tsv' | LC_ALL=C sort
}

# Also protect the collection manifest and floating aliases of the private release.
for name in secretmask secretmask%2Fsecretmask; do
    [[ "$(gh api "$base/$name" --jq .visibility)" == private ]] || exit 1
    tags "$name" > "$snapshot-$name.$1"
    test -s "$snapshot-$name.$1"
    if [[ "$1" == after ]]; then
        cmp "$snapshot-$name.before" "$snapshot-$name.after"
    fi
done

# A new GHCR package starts private. Only the first publication may start absent.
for name in secretmask-features secretmask-features%2Fsecretmask; do
    if visibility=$(gh api "$base/$name" --jq .visibility 2>"$snapshot-error"); then
        [[ "$visibility" == public || ( "$1" == after && "$visibility" == private ) ]] || exit 1
    elif [[ "$1" == before ]] && grep -q 'HTTP 404' "$snapshot-error"; then
        visibility=absent
    else
        cat "$snapshot-error" >&2
        exit 1
    fi
    if [[ "$name" == secretmask-features ]]; then
        collection=$visibility
    elif [[ "$visibility" != "$collection" ]]; then
        echo "::error::The Feature and collection have different visibility."
        exit 1
    fi
done

exact="$snapshot-exact"
if [[ "$visibility" == absent ]]; then
    : > "$exact.before"
else
    tags secretmask-features%2Fsecretmask | awk '$1 ~ /^[0-9]+\.[0-9]+\.[0-9]+$/' > "$exact.$1"
    test -s "$exact.$1"
fi
has_version() {
    awk -v version="$version" '$1 == version {found=1} END {exit !found}' "$1"
}
if [[ "$1" == before ]]; then
    if has_version "$exact.before"; then
        echo "::error::This public Feature version already exists."
        exit 1
    fi
else
    has_version "$exact.after"
    LC_ALL=C comm -23 "$exact.before" "$exact.after" > "$snapshot-changed"
    test ! -s "$snapshot-changed"
    echo "Verified $version (visibility: $visibility) and unchanged private packages."
fi
