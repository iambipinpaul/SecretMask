#!/usr/bin/env bash
# Build both choices on the target CPU. CI combines the two Linux jobs.
set -euo pipefail
cd "$(dirname "$0")/.."
out=features/src/secretmask
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
case "$(uname -s)-$(uname -m)" in
    Linux-x86_64) rid=linux-x64 ;;
    Linux-aarch64) rid=linux-arm64 ;;
    *) echo 'Build in a Linux x64 or Arm64 environment with the .NET 10 SDK, clang and zlib development headers.' >&2; exit 1 ;;
esac

publish() {
    local name=$1
    shift
    dotnet publish src/SecretMask.csproj -r "$rid" -c Release --self-contained true \
        -p:PackAsTool=false -p:DebugType=None -o "$tmp/$name" "$@"
}
publish managed -p:PublishSingleFile=true -p:PublishTrimmed=false \
    -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true
publish native -p:PublishAot=true -p:StripSymbols=true

mkdir -p "$out/bin"
install -m 0755 "$tmp/managed/SecretMask" "$out/bin/$rid"
install -m 0755 "$tmp/native/SecretMask" "$out/bin/$rid-aot"
cd "$out"
sha256sum "bin/$rid" "bin/$rid-aot" > checksums.txt
