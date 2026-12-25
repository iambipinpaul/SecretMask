#!/usr/bin/env bash
set -euo pipefail
umask 077

fail() { printf '%s\n' "$*" >&2; exit 1; }
usage() {
    printf '%s\n' 'Usage: bash scripts/linux.sh install [PUBLISH_DIR] [--port 5279] [--preview]' \
        '       bash scripts/linux.sh start|stop|restart|status|uninstall'
}

case ${1:-} in
    -h|--help) usage; exit 0 ;;
    install|start|stop|restart|status|uninstall) action=$1; shift ;;
    *) usage >&2; exit 2 ;;
esac
[[ $action == install || $# == 0 ]] || fail 'Only install accepts options.'
[[ $(uname -s) == Linux && $EUID -ne 0 ]] || fail 'Run as your regular Linux user without sudo.'
command -v systemctl >/dev/null || fail 'A systemd user session is required.'

root=${XDG_DATA_HOME:-"$HOME/.local/share"}/SecretMask
app=$root/app
state=$root/state
unit=secretmask.service
units=${XDG_CONFIG_HOME:-"$HOME/.config"}/systemd/user
service=$units/$unit
marker='# Managed by SecretMask scripts/linux.sh'
files=(SecretMask.dll SecretMask.deps.json SecretMask.runtimeconfig.json)

[[ $root == /* && $units == /* ]] || fail 'Use absolute home and XDG directories.'
for dir in "$root" "$app" "$state"; do
    [[ ! -L $dir && ( ! -e $dir || ( -d $dir && -O $dir ) ) ]] || fail "Unsafe directory: $dir"
done
if [[ -e $service || -L $service ]]; then
    [[ -f $service && ! -L $service && -O $service && $(head -n 1 "$service") == "$marker" ]] ||
        fail "Refusing to change an unmanaged unit: $service"
fi

case $action in
    start|stop|restart|status)
        [[ -f $service ]] || fail 'Install SecretMask first.'
        exec systemctl --user --no-pager --lines=0 "$action" "$unit" ;;
    uninstall)
        [[ -f $service ]] || exit 0
        systemctl --user disable --now "$unit"
        rm -- "$service"
        systemctl --user daemon-reload
        for file in "${files[@]}" demo.json; do rm -f -- "$app/$file"; done
        rmdir -- "$app" 2>/dev/null || true
        printf 'State retained at %s\n' "$state"
        exit 0 ;;
esac

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
publish=$repo/run
if [[ $# -gt 0 && $1 != -* ]]; then publish=$1; shift; fi
port=5279
preview=false
while (( $# )); do
    case $1 in
        --port) [[ $# -gt 1 ]] || fail 'Missing port.'; port=$2; shift 2 ;;
        --preview) preview=true; shift ;;
        *) fail "Unknown option: $1" ;;
    esac
done
[[ $port =~ ^[1-9][0-9]{0,4}$ && $port -le 65535 ]] || fail 'Choose a port from 1 to 65535.'
dotnet=$(type -P dotnet) || fail 'Install the .NET 10 and ASP.NET Core 10 runtimes first.'
# Paths appear in quoted systemd command arguments. Reject expansion and escape characters.
unsafe='[\\$"%[:cntrl:]]'
[[ $dotnet == /* && ! $dotnet =~ $unsafe && ! $root =~ $unsafe ]] ||
    fail 'Use plain absolute paths for dotnet and the data directory.'
for file in "${files[@]}"; do
    [[ -f $publish/$file && -r $publish/$file ]] || fail "Missing publish file: $publish/$file"
done
options=--discover
if $preview; then
    [[ -f $repo/examples/demo.json ]] || fail 'Missing examples/demo.json.'
    options="--preview --file \"$app/demo.json\""
fi

systemctl --user show --property=Version >/dev/null || fail 'Start a systemd user session first.'
mkdir -p -- "$units" "$app" "$state"
chmod 700 -- "$root" "$app" "$state"
"$dotnet" "$publish/SecretMask.dll" init --state-dir "$state"
for file in "${files[@]}"; do install -m 600 -T -- "$publish/$file" "$app/$file"; done
if $preview; then install -m 600 -T -- "$repo/examples/demo.json" "$app/demo.json"; fi

tmp=$(mktemp "$units/.secretmask.XXXXXXXX")
trap 'rm -f -- "$tmp"' EXIT
cat > "$tmp" <<EOF
$marker
[Unit]
Description=SecretMask local gateway

[Service]
Type=exec
ExecStart="$dotnet" "$app/SecretMask.dll" --chatgpt --state-dir "$state" --port $port $options
Restart=on-failure
RestartSec=5
UMask=0077
NoNewPrivileges=yes
LimitCORE=0
StandardOutput=null
StandardError=null

[Install]
WantedBy=default.target
EOF
mv -fT -- "$tmp" "$service"
systemctl --user daemon-reload
systemctl --user enable "$unit"
systemctl --user restart "$unit"
printf 'Requested SecretMask on port %s (preview=%s).\nState is stored in %s\n' "$port" "$preview" "$state"
