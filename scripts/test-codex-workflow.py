"""Offline Linux and macOS integration checks using a self-contained SecretMask binary.

Usage: python3 scripts/test-codex-workflow.py /path/to/linux-arm64
Requires Git, a .NET SDK, and Python 3.11+. All stores, TLS files and repo
contents are disposable. No provider login or external URL is used.
"""
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPSConnection, HTTPConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
from threading import Thread

CANARY = "fixture-coral-5ck8"
OTHER = "fixture-tangerine-hpy9"


class LocalResponse(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(json.dumps({"fixture": OTHER}).encode())


def actions(repo, env):
    def run(*args):
        proc = subprocess.run(args, cwd=repo, env=env, stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=60)
        if proc.returncode:
            raise RuntimeError(f"Fixture command {args[0]} failed with status {proc.returncode}")
        return proc.stdout

    run("git", "init", "--quiet", "-b", "dev")
    note = repo / "check.txt"
    note.write_text("original\n")
    run("git", "add", "check.txt")
    run("git", "-c", "user.email=fixture@example.invalid", "-c", "user.name=Fixture",
        "commit", "--quiet", "-m", "fixture")
    note.write_text("changed \u2014 \U0001f34a " + CANARY + "\n")
    branch = run("git", "branch", "--show-current")
    diff = run("git", "diff", "--no-ext-diff")
    assert branch.strip() == "dev" and CANARY in diff
    snapshots = [branch, run("git", "status", "--short"), diff, note.read_text()]
    note.rename(repo / "renamed.txt")
    snapshots.append(run("git", "status", "--short"))

    major = int(run("dotnet", "--version").split(".")[0])
    (repo / "NuGet.Config").write_text("<configuration><packageSources><clear/></packageSources></configuration>")
    (repo / "Demo.csproj").write_text(
        f'<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net{major}.0</TargetFramework>'
        '<OutputType>Exe</OutputType></PropertyGroup></Project>')
    (repo / "Program.cs").write_text(f'System.Console.WriteLine("{OTHER}");')
    snapshots.append(run("dotnet", "build", "--disable-build-servers", "--configfile", "NuGet.Config", "-v:q"))
    result = run("dotnet", f"bin/Debug/net{major}.0/Demo.dll")
    assert result.strip() == OTHER
    snapshots.append(result)
    with HTTPServer(("127.0.0.1", 0), LocalResponse) as server:
        worker = Thread(target=server.handle_request, daemon=True)
        worker.start()
        conn = HTTPConnection("127.0.0.1", server.server_port, timeout=5)
        try:
            conn.request("GET", "/fixture")
            snapshots.append(conn.getresponse().read().decode())
            assert json.loads(snapshots[-1])["fixture"] == OTHER
        finally:
            conn.close()
            worker.join(timeout=5)
    return snapshots


def check(binary, root):
    env = dict(HOME=str(root), TMPDIR=str(root), PATH=os.environ["PATH"], LANG="C.UTF-8",
               GIT_CONFIG_NOSYSTEM="1", GIT_TERMINAL_PROMPT="0",
               DOTNET_CLI_HOME=str(root), DOTNET_NOLOGO="1", DOTNET_CLI_TELEMETRY_OPTOUT="1",
               DOTNET_GENERATE_ASPNET_CERTIFICATE="false", DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE="true",
               DOTNET_BUNDLE_EXTRACT_BASE_DIR=str(root / "runtime"),
               HTTP_PROXY="http://127.0.0.1:9", HTTPS_PROXY="http://127.0.0.1:9", NO_PROXY="127.0.0.1")
    repo = root / "fixture"
    repo.mkdir()
    samples = actions(repo, env)
    dotnet = root / ".microsoft/usersecrets/test/secrets.json"
    aspire = root / ".aspire/secrets/test/Development.json"
    dotnet.parent.mkdir(parents=True)
    aspire.parent.mkdir(parents=True)
    dotnet.write_text(json.dumps({"Demo": CANARY, "Short": 180, "Mode": "auto"}))
    aspire.write_text(json.dumps({"Parameters": {"Other": OTHER}}))
    state = root / "test-state"
    subprocess.run([binary, "init", "--state-dir", state], cwd=root, env=env,
                   stdout=subprocess.DEVNULL, check=True, timeout=20)
    for args in (["--discover"], ["--chatgpt", "--state-dir", state, "--discover", "--api-clients"],
                 ["--chatgpt", "--state-dir", state, "--discover", "--mask-anthropic"]):
        result = subprocess.run([binary, *args], cwd=root, env=env, capture_output=True, timeout=10)
        assert result.returncode == 2 and b"--chatgpt" in result.stderr
    key = (state / "gateway.key").read_text().strip()
    tls = ssl.create_default_context(cafile=str(state / "ca.crt"))
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    with subprocess.Popen([binary, "--preview", "--chatgpt", "--state-dir", state,
                           "--discover", "--smart-keys", "Mode", "--agent-namespace", "team_agents",
                           "--port", str(port)], cwd=root, env=env,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as proc:
        try:
            def post(items, route="/v1/responses", raw=None):
                client = HTTPSConnection("127.0.0.1", port, context=tls, timeout=15)
                try:
                    data = raw if raw is not None else json.dumps({"input": items, "tool_choice": "auto"})
                    client.request("POST", route, data, {"Content-Type": "application/json",
                                   "X-SecretMask-Key": "Bearer " + key})
                    response = client.getresponse()
                    body = response.read()
                    assert CANARY.encode() not in body and OTHER.encode() not in body
                    return response.status, json.loads(body)
                finally:
                    client.close()

            import time
            for _ in range(150):
                if proc.poll() is not None:
                    raise RuntimeError("Preview exited")
                try:
                    assert post("hi")[0] == 200
                    break
                except ConnectionRefusedError:
                    time.sleep(0.05)
            else:
                raise RuntimeError("Preview did not start")

            for route in ("/api/v1/responses", "/api/grok/v1/responses", "/v1/messages", "/v1/chat/completions"):
                assert post("hi", route)[0] == 404
            print("PASS  no standalone API mode, provider options or API-key routes")

            state_item = {"type": "reasoning", "id": "rs_180" + "e" * 47,
                          "summary": [], "encrypted_content": "A1-b_c90Z180auto" * 12}
            history = [state_item]
            for i, output in enumerate(samples):
                call = "call_180" + f"{i:029x}"
                history += [{"type": "custom_tool_call", "id": "ctc_180" + f"{i:047x}",
                             "name": "fixture", "call_id": call, "input": "fixture"},
                            {"type": "custom_tool_call_output", "call_id": call,
                             "id": "ctco_0195a6ce-12d7-7bc3-8151-4191804a" + f"{i:04x}", "output": output}]
                status, data = post(history)
                assert status == 200 and data["preview"] and not data["forwarded"]
                assert data["matches"] == sum(text.count(t) for text in samples[:i+1] for t in (CANARY, OTHER, "180", "auto"))
            print(f"PASS  {len(samples)} checkpoints with Git, edits, .NET build/run and HTTP fixture output")

            agent = "amsg_0195a6ce-12d7-7bc3-8151-4191804adabe"
            mixed = {"service_tier": "auto", "model": "codex-auto-review", "input": [
                state_item, {"type": "agent_message", "id": agent, "author": "worker", "recipient": "parent",
                             "content": [{"type": "input_text", "text": "180 " + CANARY}]},
                {"type": "function_call", "id": "fc_180" + "a" * 47, "name": "fixture",
                 "arguments": r'{"note":"1\u00380"}', "call_id": "call_180" + "f" * 29},
                {"type": "function_call_output", "call_id": "call_180" + "f" * 29,
                 "output": {"id": agent, "service_tier": "auto"}}]}
            for route in ("/v1/responses", "/v1/responses/compact"):
                raw = json.dumps(mixed)
                status, data = post(None, route, raw)
                assert status == 200 and data["matches"] == 5 and not data["forwarded"]
                for bad in (raw.replace("agent_message", "unknown"), raw.replace("-7bc3-", "-4bc3-"),
                            raw.replace(agent, "amsg_" + CANARY), raw.replace("amsg_", "amsg_[SECRET]")):
                    assert post(None, route, bad)[0] == 422
            print("PASS  multi-agent replay, escaped arguments, nested IDs and blocked invalid history")

            action = json.dumps({"command": ["printf", "ok"], "tool": "exec_command"})
            parts = [CANARY, "Planned action JSON:", action, ">>> APPROVAL REQUEST END"]
            decision = {"outcome": {"enum": ["allow", "deny"]}, "risk_level": {}, "user_authorization": {}}
            review = json.dumps({"model": "codex-auto-review", "input": [{"role": "user", "content": [
                {"type": "input_text", "text": part} for part in parts]}],
                "text": {"format": {"name": "codex_output_schema", "schema": {"properties": decision}}}})
            restricted = json.loads(review)
            restricted["text"]["format"]["schema"]["properties"]["outcome"]["const"] = "allow"
            strict = json.loads(review)
            strict_format = strict["text"]["format"]
            strict_format.update(type="json_schema", strict=True)
            strict_format["schema"].update(type="object", required=list(decision), additionalProperties=False)
            typed = json.dumps(strict)
            del strict_format["schema"]["type"]
            ambiguous = json.loads(review)
            content = ambiguous["input"][0]["content"]
            content.extend(content[-3:])
            for route in ("/v1/responses", "/v1/responses/compact"):
                for valid in (review, typed):
                    status, data = post(None, route, valid)
                    assert status == 200 and data["matches"] == 1 and not data["forwarded"]
                for changed in (review.replace("risk_level", "risk"), json.dumps(restricted),
                                json.dumps(strict), json.dumps(ambiguous)):
                    status, data = post(None, route, changed)
                    assert status == 422 and "Nothing forwarded." in data["error"]["message"]
            print("PASS  automatic review and local rejection of changed schemas and duplicate actions on both routes")

            wait = {"type": "function_call", "name": "wait", "call_id": "call_job",
                    "arguments": json.dumps({"cell_id": "job", "yield_time_ms": 18000})}
            result = {"type": "function_call_output", "call_id": "call_job", "output": CANARY,
                      "internal_chat_message_metadata_passthrough": {"create_time": 1712345678.1802}}
            for route in ("/v1/responses", "/v1/responses/compact"):
                status, data = post([wait, result], route)
                assert status == 200 and data["matches"] == 3 and not data["forwarded"]
                assert post([dict(wait, name="other")], route)[0] == 422
                assert post([wait, dict(result, output={"pin": 180})], route)[0] == 422
                for ns in ("collaboration", "multi_agent_v1", "team_agents"):
                    args = {"timeout_ms": 18000}
                    if ns == "multi_agent_v1":
                        args["targets"] = ["reviewer"]
                    agent = dict(wait, name="wait_agent", namespace=ns, arguments=json.dumps(args))
                    status, data = post([agent, result], route)
                    assert status == 200 and data["matches"] == 3 and not data["forwarded"]
                    assert post([dict(agent, namespace="mcp__third_party")], route)[0] == 422
                    assert post([agent, dict(result, output={"pin": 180})], route)[0] == 422
            print("PASS  Codex V1, V2 and configured wait timeouts, unknown namespaces and PINs")
            print("PASS  replayed waits and timestamps, blocked numeric credentials on both routes")

            def parallel(i):
                route = "/v1/responses" if i % 2 == 0 else "/v1/responses/compact"
                count = i % 7
                status, data = post([state_item, {"type": "message", "role": "user",
                                     "content": (CANARY + " ") * count}], route)
                assert status == 200 and data["matches"] == count and data["forwarded"] is False
                return 1

            with ThreadPoolExecutor(max_workers=8) as workers:
                assert sum(workers.map(parallel, range(128))) == 128
            print("PASS  128 mixed response and compaction requests on 8 workers")
            assert post("x" * (7 * 1024 * 1024) + CANARY)[1]["matches"] == 1
            assert post((CANARY + " ") * 100001)[0] == 422
            assert post("unused", raw="{broken")[0] == 422
            assert post([{"type": "input_image"}])[0] == 422
            assert post("hello", route="/v1/responses?extra=1")[0] == 404
            aspire.write_text("{")
            assert post("unavailable")[0] == 503
            aspire.write_text(json.dumps({"Parameters": {"Other": "new-fixture-key"}}))
            assert post(OTHER + " new-fixture-key")[1]["matches"] == 2
            print("PASS  large request, match cap, invalid requests, store recovery and rotation")
            isolated = dotnet.parent.parent / "a89f4d3b-a7e4-4a47-8f70-0977b273510f" / "secrets.json"
            isolated.parent.mkdir()
            isolated.write_bytes(dotnet.read_bytes())
            assert post(CANARY)[1]["matches"] == 1
            edited = dotnet.with_suffix(".tmp")
            edited.write_text(json.dumps({"Token": "rotated-fixture-key", "Mode": "auto"}))
            edited.replace(dotnet)
            history = CANARY + " rotated-fixture-key " + OTHER + " new-fixture-key"
            assert post(history)[1]["matches"] == 4
            isolated.unlink()
            isolated.parent.rmdir()
            status, data = post(history, "/v1/responses/compact")
            assert status == 200 and data["matches"] == 4 and not data["forwarded"]
            print("PASS  manual rotation and isolated Aspire cleanup during a session")
            assert post("automatic automation token: auto " + CANARY)[1]["matches"] == 2
            assert post("automatic")[1]["decision"] == "allow"
            aspire.write_text(json.dumps({"Parameters": {"Password": "matic"}}))
            assert post("automatic")[1]["matches"] == 2
            aspire.write_text(json.dumps({"Parameters": {"Connection": "Host=db;Password=auto"}}))
            assert post("automation")[1]["matches"] == 1
            aspire.write_text(json.dumps({"Parameters": {"Other": OTHER}}))
            assert post("automation")[1]["matches"] == 1
            print("PASS  strict Aspire credential overrides smart .NET setting across rotations")
        finally:
            proc.terminate()


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run with Python assertions enabled")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="secretmask-smoke-") as tmp:
        check(Path(sys.argv[1]).resolve(strict=True), Path(tmp))
