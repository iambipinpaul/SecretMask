"""Check a fresh SecretMask preview inside the example dev container, without ChatGPT sign-in."""
import http.client
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import time
import tomllib

def check(test, what):
    if not test:
        raise SystemExit("Failed: " + what)
    print("PASS  " + what)

check(os.getuid() != 0, "running as the development user")
preview = ["/usr/local/bin/secretmask-preview"]
subprocess.run(preview + ["status"], check=True)
state = Path.home() / ".local/share/secretmask-preview/state"
before = (state / "ca.crt").read_bytes()
subprocess.run(preview + ["start"], check=True)
check((state / "ca.crt").read_bytes() == before, "repeated startup kept the certificate")
config = Path(os.getenv("CODEX_HOME", str(Path.home() / ".codex"))) / "config.toml"
settings = tomllib.loads(config.read_text())
provider = settings["model_providers"]["secretmask-chatgpt"]
check(settings["forced_login_method"] == "chatgpt" and settings["model_provider"] == "secretmask-chatgpt" and
      provider["base_url"] == "https://127.0.0.1:5279/v1" and
      provider["requires_openai_auth"] and not provider["supports_websockets"] and
      not {"env_key", "experimental_bearer_token", "auth"}.intersection(provider),
      "container profile requires ChatGPT sign-in through the HTTPS gateway")
export = provider["gateway_oauth"]["credential_export"]
command = ["/usr/local/bin/secretmask", "gateway-key", "--state-dir", str(state)]
check([export["command"], *export["args"]] == command, "credential helper uses the self-contained executable")
key = subprocess.check_output(command, text=True).strip()
tls = ssl.create_default_context(cafile=os.environ["CODEX_CA_CERTIFICATE"])
# Exercise the same strict certificate checks on Ubuntu 24.04 as on 26.04.
tls.verify_flags |= ssl.VERIFY_X509_STRICT
samples = ["pear-demo-4827", "sample-local-only-7298"]

def request(prompt, stream=False, authorized=True, port=5279):
    headers = {"Content-Type": "application/json"}
    if authorized:
        headers["X-SecretMask-Key"] = "Bearer " + key
    body = {"input": prompt, "stream": stream,
            "tools": [{"type": "function", "parameters": {"properties": {"attachments": {"type": "array"}}}}]}
    conn = http.client.HTTPSConnection("127.0.0.1", port, context=tls, timeout=10)
    try:
        conn.request("POST", "/v1/responses", json.dumps(body), headers)
        response = conn.getresponse()
        return response.status, response.read().decode()
    finally:
        conn.close()

check(request("hello", authorized=False)[0] == 401, "missing local key rejected")
if os.environ.get("EXPECT_SMART") == "true":
    status, body = request("automatic automation password=auto token: auto " + samples[0])
    check(status == 200 and json.loads(body) == {"preview": True, "forwarded": False,
          "decision": "mask", "matches": 3}, "smart preview preserves words and masks assignments and credentials")
    status, body = request("automatic automation")
    check(status == 200 and json.loads(body)["decision"] == "allow", "smart preview avoids word collisions")
else:
    check(not Path("/usr/local/share/secretmask/smart-keys").read_text().strip(),
          "strict matching is the Feature default")
for prompt, decision, count in [("Test " + " and ".join(samples), "mask", 2), ("hello", "allow", 0)]:
    status, body = request(prompt)
    check(status == 200 and json.loads(body) == {"preview": True, "forwarded": False,
          "decision": decision, "matches": count}, f"offline decision {decision}, {count} matches")
status, body = request("Test " + " and ".join(samples), stream=True)
check(status == 200 and "response.completed" in body and "Matches: 2." in body
      and not any(item in body for item in samples), "streaming preview returned only the result")
with tempfile.TemporaryDirectory() as tmp:
    # Also run the installed binary with a synthetic short value. Leave the
    # automatic preview on 5279 and its fictional demo file alone.
    fixture = Path(tmp) / "fixture.json"
    fixture.write_text('{"short":"180"}')
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    ref = "call_180" + "b" * 29
    history = [
        {"type": "custom_tool_call", "id": "ctc_180" + "a" * 47, "call_id": ref, "name": "fixture", "input": "read 180"},
        {"type": "custom_tool_call_output", "id": "ctco_0195a6ce-12d7-7bc3-8151-4191804adabe",
         "call_id": ref, "output": "result 180"},
    ]
    with subprocess.Popen([command[0], "--chatgpt", "--preview", "--file", str(fixture),
                           "--state-dir", str(state), "--port", str(port)]) as child:
        try:
            for _ in range(100):
                if child.poll() is not None:
                    raise SystemExit("Temporary preview exited before the tool replay")
                try:
                    status, body = request(history, port=port)
                    break
                except ConnectionRefusedError:
                    time.sleep(0.1)
            else:
                raise SystemExit("Timed out waiting for the tool replay preview")
            check(status == 200 and json.loads(body) == {"preview": True, "forwarded": False,
                  "decision": "mask", "matches": 2}, "custom tool replay masks only input and output")
            state_text = "A1-b_c90Z180auto" * 12
            reasoning = {"type": "reasoning", "id": "rs_180" + "a" * 47,
                         "summary": [{"type": "summary_text", "text": "value 180"}],
                         "encrypted_content": state_text}
            status, body = request([reasoning, *history], port=port)
            check(status == 200 and json.loads(body) == {"preview": True, "forwarded": False,
                  "decision": "mask", "matches": 3}, "reasoning replay preserves IDs and opaque state but masks text")
            status, reason = request([{**reasoning, "encrypted_content": "180"}], port=port)
            check(status == 422 and "180" not in reason, "reject malformed protected state without exposing its value")
            history[1]["call_id"] = "call_[SECRET]"
            check(request(history, port=port)[0] == 422, "damaged tool reference blocked locally")
        finally:
            child.terminate()

    existing = Path(tmp) / "config.toml"
    original = 'model_provider = "original"\n'
    existing.write_text(original)
    result = subprocess.run(preview + ["start"], env={**os.environ, "CODEX_HOME": tmp}, capture_output=True)
    check(result.returncode != 0 and b"configuration differs" in result.stderr and existing.read_text() == original,
          "conflicting configuration refused and left intact")
    for replacement in ["", 'forced_login_method = "api"']:
        original = config.read_text().replace('forced_login_method = "chatgpt"', replacement)
        existing.write_text(original)
        for operation in ["start", "status"]:
            result = subprocess.run(preview + [operation], env={**os.environ, "CODEX_HOME": tmp}, capture_output=True)
            check(result.returncode != 0 and b"forced_login_method" in result.stderr and existing.read_text() == original,
                  f"{operation} refuses a missing or conflicting login policy without changing the profile")
