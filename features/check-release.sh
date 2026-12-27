#!/usr/bin/env bash
# Publication is limited to the dedicated collection. Never fall back to the repo name.
set -euo pipefail
case "${1:-}" in prepare|before|after) ;; *) exit 2 ;; esac
if [[ "$FEATURE_NAMESPACE" != iambipinpaul/secretmask-features ||
      "$GITHUB_REPOSITORY" != iambipinpaul/SecretMask ||
      "$GITHUB_REF" != refs/heads/main ||
      ( "$GITHUB_EVENT_NAME" != push && ! ( "$GITHUB_EVENT_NAME" == workflow_dispatch && "${OPERATION:-}" == publish ) ) ]]; then
    echo "::error::Expected the public SecretMask repository, main branch and public Feature namespace."
    exit 1
fi

manifest=features/src/secretmask/devcontainer-feature.json
version=$(jq -er 'select(.id == "secretmask" and (has("legacyIds") | not)) | .version' "$manifest")
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || exit 1
# A rerun keeps its workflow number. Stamp only the runner's copy before testing.
[[ "$GITHUB_RUN_NUMBER" =~ ^[1-9][0-9]*$ ]] || exit 1
candidate="${version%.*}.$GITHUB_RUN_NUMBER"
if [[ "$1" == prepare ]]; then
    jq --arg version "$candidate" '.version = $version' "$manifest" > "$manifest.tmp"
    mv "$manifest.tmp" "$manifest"
    echo "version=$candidate" >> "$GITHUB_OUTPUT"
    exit 0
fi
[[ "$version" == "$candidate" ]] || exit 1
[[ "$(gh api "repos/$GITHUB_REPOSITORY" --jq .visibility)" == public ]] || exit 1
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

for name in secretmask-features secretmask-features%2Fsecretmask; do
    [[ "$(gh api "$base/$name" --jq .visibility)" == public ]] || exit 1
done

exact="$snapshot-exact"
tags secretmask-features%2Fsecretmask > "$snapshot-tags"
awk '$1 ~ /^[0-9]+\.[0-9]+\.[0-9]+$/' "$snapshot-tags" > "$exact.$1"
test -s "$exact.$1"
if [[ "$1" == before ]]; then
    newest=$(cut -f1 "$exact.before" | sort -V | tail -1)
    if [[ "$newest" == "$version" ]]; then
        # Even a duplicate publish can rewrite the collection's latest manifest.
        echo "Skipping publication of existing $version. Verifying it again."
        echo 'publish=false' >> "$GITHUB_OUTPUT"
    elif [[ $(printf '%s\n' "$newest" "$version" | sort -V | tail -1) == "$version" ]]; then
        echo 'publish=true' >> "$GITHUB_OUTPUT"
    else
        echo "::error::Refusing to replace $newest with older $version."
        exit 1
    fi
else
    digest=$(awk -v tag="$version" '$1 == tag {print $2}' "$exact.after")
    [[ -n "$digest" && "$digest" == "$(awk -v tag="${version%.*}" '$1 == tag {print $2}' "$snapshot-tags")" ]] || exit 1
    LC_ALL=C comm -23 "$exact.before" "$exact.after" > "$snapshot-changed"
    test ! -s "$snapshot-changed"
    echo "Verified public $version, its minor alias and unchanged private packages."
fi
