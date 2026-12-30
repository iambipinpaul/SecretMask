#!/usr/bin/env bash
# Only the temporary workspace and synthetic stores enter this container.
set -euo pipefail
cd "$(dirname "$0")"
root=$(mktemp -d)
workspace="$root/workspace"
container=
cleanup() {
    if [[ -n "$container" ]]; then docker rm -f "$container" >/dev/null; fi
    rm -rf "$root"
}
trap cleanup EXIT
# The CI runner and the container user can have different UIDs.
install -d -m 0755 "$workspace" "$workspace/.devcontainer"
cp -R src/secretmask "$workspace/.devcontainer/"
jq '.resolute_live | .features = {"./secretmask": .features.secretmask} |
    .runArgs = ["--network=none"]' test/secretmask/scenarios.json > "$workspace/.devcontainer/devcontainer.json"
container=$(devcontainer up --workspace-folder "$workspace" --mount-workspace-git-root false \
    --update-remote-user-uid-default off | jq -er .containerId)
docker exec -u vscode "$container" secretmask-gateway status
certificate=$(docker exec -u vscode "$container" sha256sum /usr/local/share/secretmask/ca.crt)
# No IDE, SSH shell, or lifecycle command to start the gateway on this boot.
docker restart -t 5 "$container" >/dev/null
docker exec -i -u vscode "$container" bash -s <<'TEST'
set -euo pipefail
gateway() { pgrep -u "$(id -u)" -x secretmask; }
ready() {
    for _ in {1..100}; do
        if secretmask-gateway status >/dev/null 2>&1; then
            [[ $(gateway) =~ ^[0-9]+$ ]]
            return
        fi
        sleep 0.2
    done
    secretmask-gateway status
}
ready
echo 'PASS  container restart without lifecycle hooks'
original=$(gateway)
store="$HOME/.microsoft/usersecrets/recovery"
mkdir -p "$store"
echo '{' > "$store/secrets.json"
if message=$(secretmask-gateway status 2>&1); then exit 1; fi
[[ "$message" == *'Live forwarding blocked'* ]]
secretmask-gateway start
echo '{"Demo":"synthetic-recovery-4271"}' > "$store/secrets.json"
ready
[[ $(gateway) == "$original" ]]
echo 'PASS  blocked secret scan leaves the same gateway running'
kill -KILL "$original"
ready
replacement=$(gateway)
[[ "$replacement" != "$original" ]]
echo 'PASS  crash recovery without another shell or start command'
supervisor=$(ps -o ppid= -p "$replacement" | tr -d ' ')
[[ "$supervisor" -gt 1 && $(ps -o comm= -p "$supervisor") == supervise.sh ]]
kill -TERM "$supervisor"
for _ in {1..50}; do gateway >/dev/null || break; sleep 0.1; done
if gateway >/dev/null; then exit 1; fi
ssh_env=(env -u CODEX_CA_CERTIFICATE SSH_CONNECTION='127.0.0.1 4040 127.0.0.1 2222' SHLVL=0)
for shell in bash zsh; do
    "${ssh_env[@]}" "$shell" -lc 'echo connected' > "/tmp/$shell.out" 2>&1 &
done
wait
for shell in bash zsh; do [[ $(cat "/tmp/$shell.out") == connected ]]; done
ready
[[ $(pgrep -x supervise.sh) =~ ^[0-9]+$ ]]
echo 'PASS  simultaneous SSH sessions recover one supervisor and gateway silently'
orphan=$(gateway)
kill -KILL "$(pgrep -x supervise.sh)"
zsh -ic true </dev/null
[[ $(gateway) == "$orphan" ]]
[[ $(pgrep -x supervise.sh) =~ ^[0-9]+$ ]]
kill -KILL "$orphan"
ready
echo 'PASS  interactive shell replaces a lost supervisor without restarting a healthy gateway'
TEST
[[ $(docker exec -u vscode "$container" sha256sum /usr/local/share/secretmask/ca.crt) == "$certificate" ]]
