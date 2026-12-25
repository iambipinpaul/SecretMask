#!/usr/bin/env bash
# Compare the installed bytes with the expected entry in the package manifest.
set -euo pipefail
case "$(uname -m)" in
    x86_64) rid=linux-x64 ;;
    aarch64) rid=linux-arm64 ;;
    *) exit 1 ;;
esac
case "$1" in
    managed) name="bin/$rid" ;;
    aot) name="bin/$rid-aot" ;;
    *) exit 1 ;;
esac
expected=$(awk -v name="$name" '$2 == name {print $1}' /usr/local/share/secretmask/checksums.txt)
actual=$(sha256sum /usr/local/bin/secretmask)
test "$expected" = "${actual%% *}"
echo "PASS  installed $name"
