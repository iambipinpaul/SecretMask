#!/bin/bash
# Per-user LaunchAgent. Compatible with the Bash that ships with macOS.
set -euo pipefail
umask 077
unset CDPATH

fail() { printf 'SecretMask: %s\n' "$*" >&2; exit 1; }
usage() {
    cat <<'USAGE'
Usage: scripts/macos.sh install [published-dir] [--preview] [--port N]
       scripts/macos.sh render-plist [--preview] [--port N]
       scripts/macos.sh start|stop|restart|status|uninstall
Install defaults to live discovery on port 5279. Preview uses only the demo.
USAGE
}

action=${1:-help}
case "$action" in
    help|-h|--help) usage; exit 0 ;;
    install|render-plist|start|stop|restart|status|uninstall) shift ;;
    *) usage >&2; exit 2 ;;
esac

[[ ${HOME:-} == /* && $HOME != / ]] || fail 'An absolute home directory is required.'
label=local.secretmask.gateway
domain="gui/$UID"
target="$domain/$label"
agents="$HOME/Library/LaunchAgents"
plist="$agents/$label.plist"
base="$HOME/Library/Application Support/SecretMask"
app="$base/app"
state="$base/state"
payload=(SecretMask.dll SecretMask.deps.json SecretMask.runtimeconfig.json)

if [[ $action == install || $action == render-plist ]]; then
    root=$(cd "$(dirname "$0")/.." && pwd -P)
    published="$root/run"
    if [[ $action == install && $# -gt 0 && ${1:-} != -* ]]; then
        published=$1
        shift
    fi
    port=5279
    preview=false
    while (( $# )); do
        case "$1" in
            --preview) preview=true ;;
            --port)
                [[ ${2:-} =~ ^[1-9][0-9]{0,4}$ ]] && (( $2 <= 65535 )) || fail 'Expected --port 1 through 65535.'
                port=$2
                shift ;;
            *) usage >&2; exit 2 ;;
        esac
        shift
    done
    dotnet=$(type -P dotnet) || fail 'Install the ASP.NET Core runtime and put dotnet on PATH.'
    [[ $dotnet == /* && -x $dotnet ]] || fail 'Use an absolute directory for dotnet on PATH.'
elif (( $# )); then
    usage >&2
    exit 2
fi

render_plist() {
    local arg escaped
    local args=("$dotnet" "$app/SecretMask.dll" --chatgpt --state-dir "$state" --port "$port")
    if [[ $preview == true ]]; then
        args+=(--preview --file "$app/demo.json")
    else
        args+=(--discover)
    fi
    cat <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>$label</string>
  <key>ProgramArguments</key>
  <array>
PLIST
    for arg in "${args[@]}"; do
        escaped=$(printf '%s\n' "$arg" | /usr/bin/sed 's/&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g')
        printf '    <string>%s</string>\n' "$escaped"
    done
    cat <<'PLIST'
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
  <key>ThrottleInterval</key><integer>15</integer>
  <key>Umask</key><string>0077</string>
  <key>HardResourceLimits</key><dict><key>Core</key><integer>0</integer></dict>
  <key>StandardOutPath</key><string>/dev/null</string>
  <key>StandardErrorPath</key><string>/dev/null</string>
</dict>
</plist>
PLIST
}

if [[ $action == render-plist ]]; then render_plist; exit 0; fi
[[ $OSTYPE == darwin* && $EUID != 0 ]] || fail 'Run from your macOS login session without sudo.'
PATH=/usr/bin:/bin:/usr/sbin:/sbin
for path in "$agents" "$plist" "$base" "$app" "$state"; do
    [[ ! -L $path && ( ! -e $path || -O $path ) ]] || fail "Expected an owned, unlinked path: $path"
done
[[ ! -e $plist || -f $plist ]] || fail "Expected a file at $plist"
for file in "${payload[@]}" demo.json; do
    path="$app/$file"
    [[ ! -L $path && ( ! -e $path || -f $path ) ]] || fail "Expected a regular file at $path"
done

loaded() { launchctl print "$target" >/dev/null 2>&1; }
wait_ready() {
    local result i
    for ((i=0; i<40; i++)); do
        result=$(/usr/bin/curl -qfs --noproxy '*' --max-time 1 --cacert "$state/ca.crt" \
            "https://127.0.0.1:$port/health" 2>/dev/null) || result=
        if [[ $result == "{\"service\":\"SecretMask\",\"preview\":$preview}" ]]; then return 0; fi
        sleep 0.25
    done
    fail 'Gateway did not start in the requested mode. Check port, runtime, and secret sources.'
}
unload() {
    if ! loaded; then return 0; fi
    launchctl bootout "$target"
    local i
    for ((i=0; i<40; i++)); do
        if ! loaded; then return 0; fi
        sleep 0.25
    done
    fail 'The previous agent is still shutting down.'
}
bootstrap() {
    # launchd can briefly keep the old registration after a successful bootout.
    local i error code
    for ((i=0; i<12; i++)); do
        if error=$(launchctl bootstrap "$domain" "$plist" 2>&1); then return 0; else code=$?; fi
        if [[ $code != 5 ]]; then break; fi
        sleep 0.25
    done
    printf '%s\n' "$error" >&2
    return "$code"
}
show_status() {
    # Raw launchctl print output can include environment variables.
    if loaded; then
        launchctl list | awk -v id="$label" '$3 == id {print "SecretMask loaded. PID " $1 ", last exit " $2}'
    elif [[ -f $plist ]]; then
        echo 'SecretMask stopped.'
    else
        echo 'SecretMask is not installed.'
    fi
}

install_agent() {
    local file
    mkdir -p "$agents" "$base" "$state"
    chmod 700 "$base" "$state"
    stage=$(mktemp -d "$base/.install.XXXXXXXX")
    trap 'rm -rf "$stage"' EXIT
    mkdir "$stage/app"
    for file in "${payload[@]}"; do
        [[ -f $published/$file ]] || fail "Missing $file in $published. Publish SecretMask first."
        install -m 600 "$published/$file" "$stage/app/$file"
    done
    if [[ $preview == true ]]; then
        install -m 600 "$root/examples/demo.json" "$stage/app/demo.json"
    fi
    render_plist > "$stage/$label.plist"
    plutil -lint -s "$stage/$label.plist"
    "$dotnet" "$stage/app/SecretMask.dll" init --state-dir "$state" >/dev/null 2>&1 ||
        fail 'Credential initialization failed. Check the runtime and state directory.'

    # Back up only files that this installer owns. Never move or delete state.
    mkdir -p "$app" "$stage/previous"
    chmod 700 "$app"
    for file in "${payload[@]}" demo.json; do
        if [[ -f $app/$file ]]; then install -m 600 "$app/$file" "$stage/previous/$file"; fi
    done
    if [[ -f $plist ]]; then install -m 600 "$plist" "$stage/previous.plist"; fi
    was_loaded=false
    if loaded; then was_loaded=true; fi
    unload
    trap 'rollback' EXIT
    for file in "${payload[@]}"; do mv -f "$stage/app/$file" "$app/$file"; done
    if [[ $preview == true ]]; then mv -f "$stage/app/demo.json" "$app/demo.json"; else rm -f "$app/demo.json"; fi
    mv -f "$stage/$label.plist" "$plist"
    bootstrap
    wait_ready
    trap 'rm -rf "$stage"' EXIT
    if [[ $preview == true ]]; then echo "Preview installed on port $port."; else echo "Live discovery installed on port $port."; fi
    show_status
}

rollback() {
    local file
    echo 'Installation failed. Restoring the previous files.' >&2
    unload || true
    for file in "${payload[@]}" demo.json; do
        if [[ -f $stage/previous/$file ]]; then mv -f "$stage/previous/$file" "$app/$file"; else rm -f "$app/$file"; fi
    done
    if [[ -f $stage/previous.plist ]]; then mv -f "$stage/previous.plist" "$plist"; else rm -f "$plist"; fi
    if [[ $was_loaded == true && -f $plist ]]; then bootstrap; fi
    rm -rf "$stage"
}

case "$action" in
    install) install_agent ;;
    start|restart)
        [[ -f $plist ]] || fail 'Install SecretMask first.'
        if ! loaded; then
            bootstrap
        elif [[ $action == restart ]]; then
            launchctl kickstart -k "$target"
        else
            launchctl kickstart "$target"
        fi
        show_status ;;
    status) show_status ;;
    stop) unload; show_status ;;
    uninstall)
        unload
        rm -f "$plist"
        for file in "${payload[@]}" demo.json; do rm -f "$app/$file"; done
        rmdir "$app" 2>/dev/null || true
        echo "Uninstalled SecretMask. Credentials retained at $state." ;;
esac
