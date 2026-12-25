#!/usr/bin/env bash
# Exact version tags must keep resolving to the same manifest after publication.
set -euo pipefail
snapshot="$RUNNER_TEMP/secretmask-versions"
list_versions() {
    gh api --paginate 'users/iambipinpaul/packages/container/secretmask%2Fsecretmask/versions?per_page=100' \
        --jq '.[] | .name as $digest | .metadata.container.tags[] | select(test("^[0-9]+[.][0-9]+[.][0-9]+$")) | [., $digest] | @tsv' | sort -V
}
case "${1:-}" in
    before)
        list_versions > "$snapshot"
        test -s "$snapshot"
        echo "Recorded $(wc -l < "$snapshot") existing exact Feature versions."
        ;;
    after)
        version=$(jq -er .version features/src/secretmask/devcontainer-feature.json)
        for attempt in {1..6}; do
            list_versions > "$snapshot.after"
            if awk -v version="$version" '$1 == version {found=1} END {exit !found}' "$snapshot.after" &&
                [[ -z $(grep -Fvx -f "$snapshot.after" "$snapshot") ]]; then
                cat "$snapshot.after"
                echo "All previous exact versions retained their original digests."
                exit 0
            fi
            sleep 5
        done
        echo "::error::Missing new version or an existing Feature digest changed."
        diff -u "$snapshot" "$snapshot.after" || true
        exit 1
        ;;
    *) exit 2 ;;
esac
