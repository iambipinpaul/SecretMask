"""Exercise the real Codex app-server protocol inside an offline disposable container."""
import json
import os
from pathlib import Path
import shlex
import signal
import subprocess
import tempfile
import time

if (not __debug__ or not Path("/.dockerenv").exists() or
        any(p.parent.name != "lo" and int(p.read_text(), 16) & 1 for p in Path("/sys/class/net").glob("*/flags"))):
    raise SystemExit("Run only in a disposable Docker container with --network none and checks enabled.")


def write_fixture(*extra):
    Path("fixture.json").write_text(json.dumps({
        "Display": {"Mode": "auto"}, "credentials": ["180", "test-canary-79031", *extra]
    }))


def exercise(proc, home):
    def send(**msg):
        proc.stdin.write(json.dumps(msg) + "\n")
        proc.stdin.flush()

    def receive():
        msg = json.loads(proc.stdout.readline())
        assert "error" not in msg, str(msg.get("error"))[:200]
        return msg

    def call(method, **params):
        send(method=method, id=1, params=params)
        while True:
            msg = receive()
            if msg.get("id") == 1 and "result" in msg:
                return msg["result"]
            assert "id" not in msg, msg.get("method")

    call("initialize", clientInfo={"name": "offline_test", "version": "1"}, capabilities={"experimentalApi": True})
    send(method="initialized")
    catalog = call("model/list", includeHidden=False)["data"]
    models = [m["model"] for m in catalog]
    assert len(set(models)) > 1
    efforts = {m["model"]: [e["reasoningEffort"] for e in m["supportedReasoningEfforts"]] for m in catalog}
    assert all(efforts.values()), "A model has no declared effort choices"
    print("model count", len(models))
    def chat(thread, step):
        Path("case").write_text(f"threads\n{step}")
        Path("observed").write_text("")
        turn = call("turn/start", threadId=thread,
                    input=[{"type": "text", "text": "Fixture test-canary-79031"}])
        while True:
            msg = receive()
            assert "id" not in msg, msg.get("method")
            if msg.get("method") == "turn/completed" and msg["params"]["turn"]["id"] == turn["turn"]["id"]:
                assert msg["params"]["turn"]["status"] == "completed", step
                break
        expected = ["child-received", "spawn"] if step == "spawn" else [step]
        assert Path("observed").read_text().splitlines() == expected, step

    first = call("thread/start", model=models[0], cwd=str(home / "work"))["thread"]["id"]
    chat(first, "new")
    chat(first, "continue")
    fork = call("thread/fork", threadId=first)["thread"]["id"]
    assert fork != first
    chat(fork, "fork")
    resumed = call("thread/resume", threadId=first)["thread"]["id"]
    assert resumed == first
    chat(resumed, "resume")
    fresh = call("thread/start", model=models[0], cwd=str(home / "work"))["thread"]["id"]
    assert fresh not in (first, fork)
    write_fixture("root", fresh[:4])
    chat(fresh, "spawn")
    print("PASS fresh chats, continuation, fork, resume and Codex-spawned reviewer")

    start = call("thread/start", ephemeral=True, model=models[0], cwd=str(home / "work"),
                 sandbox="workspace-write", approvalPolicy="on-request", approvalsReviewer="user")
    thread_id = start["thread"]["id"]
    # Generate a collision in this exact test thread for the whole mode matrix.
    write_fixture("root", thread_id[:4])
    levels = [(model, level) for i in range(max(map(len, efforts.values()))) for model in models
              for level in efforts[model][i:i + 1]]
    cases = [(model, mode, level) for mode in ("accept", "allow", "full", "decline", "deny")
             for model, level in levels]
    cases.extend((models[0], case, efforts[models[0]][0])
                 for case in ("invalid", "allow", "sensitive", "allow", "blocked", "accept"))
    previous = models[0]
    compactions = 0
    for n, (model, mode, effort) in enumerate(cases):
        manual = mode in ("accept", "decline")
        full = mode == "full"
        marker = "MODE_OK_" + chr(65 + n // 26) + chr(65 + n % 26)
        if mode == "blocked":
            write_fixture("risk_level")
        Path("case").write_text(f"{n}\n{mode}\n{model}\n{effort}\n{previous}")
        previous = model
        Path("observed").write_text("")
        turn = call("turn/start", threadId=thread_id, model=model, effort=effort,
                    input=[{"type": "text", "text": f"Print {marker} for automation auto test-canary-79031"}],
                    approvalPolicy="never" if full else "on-request",
                    approvalsReviewer="user" if manual or full else "auto_review",
                    sandboxPolicy={"type": "dangerFullAccess" if full else "workspaceWrite"})
        manual_count = 0
        while True:
            msg = receive()
            method = msg.get("method")
            params = msg.get("params", {})
            if "id" in msg:
                assert manual and method == "item/commandExecution/requestApproval", method
                assert params.get("threadId") == thread_id and params.get("turnId") == turn["turn"]["id"]
                assert shlex.split(params["command"]) in ([shell, "-lc", f"printf {marker}"] for shell in ("/bin/zsh", "/bin/bash"))
                manual_count += 1
                send(id=msg["id"], result={"decision": mode})
            elif method == "turn/completed":
                assert params["turn"]["id"] == turn["turn"]["id"]
                assert params["turn"]["status"] == "completed", (n, mode, params["turn"].get("error"))
                break
        observed = Path("observed").read_text().splitlines()

        assert manual_count == int(manual)
        assert all(line == "local-422" or line.endswith(" True True") for line in observed), (n, mode, observed)
        stages = [line.split()[0] for line in observed]
        if stages[0] == "compact":
            stages.pop(0)
            compactions += 1
        assert stages[0] == "start"
        assert stages[-1] == ("executed" if mode in ("accept", "allow", "full") else "stopped"), (n, mode, observed)
        if mode in ("blocked", "sensitive"):
            assert stages[1:-1] and set(stages[1:-1]) == {"local-422"}, (n, mode, observed)
        elif mode == "invalid":
            assert stages[1:-1] and set(stages[1:-1]) == {"review"}
        else:
            assert stages[1:-1] == (["review"] if mode in ("allow", "deny") else [])
        if (n + 1) % len(levels) == 0:
            print("PASS", len(levels), "model and effort pairs with", mode)
    print("PASS stable masked thread and cache IDs across model, effort and approval changes")
    print("PASS", len(cases), "turns including reviewer errors, blocked action, schema collision and recovery.", compactions, "compactions")


def main():
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        os.chdir(home)
        env = dict(HOME=tmp, CODEX_HOME=tmp, PATH=os.environ["PATH"], LANG="C.UTF-8",
                   DOTNET_CLI_HOME=tmp, DOTNET_CLI_TELEMETRY_OPTOUT="1", DOTNET_NOLOGO="1")
        for src in Path("/source").glob("*.cs"):
            Path(src.name).write_bytes(src.read_bytes())
        Path("OfflineProvider.cs").write_bytes(Path(__file__).with_name("OfflineProvider.cs").read_bytes())
        major = subprocess.check_output(["dotnet", "--version"], env=env, text=True).split(".")[0]
        Path("NuGet.Config").write_text("<configuration><packageSources><clear/></packageSources></configuration>")
        Path("Modes.csproj").write_text(f"""<Project Sdk="Microsoft.NET.Sdk.Web"><PropertyGroup>
            <TargetFramework>net{major}.0</TargetFramework><StartupObject>OfflineProvider</StartupObject>
            <ImplicitUsings>enable</ImplicitUsings><Nullable>enable</Nullable>
            <EnableDefaultContentItems>false</EnableDefaultContentItems></PropertyGroup></Project>""")
        subprocess.run(["dotnet", "build", "--disable-build-servers", "--configfile", "NuGet.Config", "-v:q"], env=env, check=True)
        write_fixture()
        with subprocess.Popen(["dotnet", f"bin/Debug/net{major}.0/Modes.dll"], env=env, stdout=subprocess.DEVNULL) as gateway:
            try:
                for _ in range(200):
                    if Path("address").exists() and Path("address").stat().st_size:
                        break
                    time.sleep(0.05)
                address = Path("address").read_text()
                assert address.startswith("https://127.0.0.1:")
                Path("work").mkdir()
                Path("config.toml").write_text(f"""model_provider="offline"
[model_providers.offline]
name="Offline"
wire_api="responses"
base_url="{address}/v1"
supports_websockets=false
request_max_retries=0
stream_max_retries=0
env_key="TEST_AUTH"
[model_providers.offline.http_headers]
X-SecretMask-Key="Bearer {Path('identity/gateway.key').read_text().strip()}"
ChatGPT-Account-ID="894c4dda-e4b6-4204-9374-d859d7468768"
""")
                env.update(TEST_AUTH="synthetic-only", CODEX_CA_CERTIFICATE=str(home / "identity/ca.crt"))
                with subprocess.Popen(["codex", "app-server"], cwd="work", env=env, stdin=subprocess.PIPE,
                                      stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True) as proc:
                    try:
                        signal.alarm(300)
                        exercise(proc, home)
                    finally:
                        proc.terminate()
            finally:
                gateway.terminate()


main()
