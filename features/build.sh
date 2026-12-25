#!/usr/bin/env bash
# Assemble exactly the payload consumed by the official Dev Container CLI.
set -euo pipefail
cd "$(dirname "$0")/.."
out=features/src/secretmask
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$out/bin"
for rid in linux-x64 linux-arm64; do
    dotnet publish src/SecretMask.csproj -r "$rid" -c Release --self-contained true \
        -p:PackAsTool=false -p:PublishSingleFile=true -p:PublishTrimmed=false \
        -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true \
        -p:DebugType=None -o "$tmp/$rid"
    install -m 0755 "$tmp/$rid/SecretMask" "$out/bin/$rid"
done
cd "$out"
if command -v sha256sum >/dev/null; then
    sha256sum bin/linux-arm64 bin/linux-x64 > checksums.txt
else
    shasum -a 256 bin/linux-arm64 bin/linux-x64 > checksums.txt
fi
