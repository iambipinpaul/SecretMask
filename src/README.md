# SecretMask for .NET

SecretMask is a local proxy that masks or blocks known secrets in Codex requests using ChatGPT sign-in. Provider API keys are unsupported. It can discover .NET User Secrets and Aspire development secrets, or read trusted JSON files you choose. Only requests routed through the proxy are checked.

## Try the installed tool offline

Save this fictional example as `demo.json` in a temporary directory.

```json
{"Password":"pear-demo-4827"}
```

On macOS or Linux, start the local preview from that directory.

```sh
state="$HOME/.secretmask-demo"
secretmask init --state-dir "$state"
secretmask --chatgpt --state-dir "$state" --file demo.json --preview
```

In a second terminal, send the fictional password using the private local gateway credential. This offline check requires no ChatGPT account.

```sh
state="$HOME/.secretmask-demo"
secretmask gateway-key --state-dir "$state" |
  sed 's/^/X-SecretMask-Key: Bearer /' |
  curl -q --noproxy '*' -fsS --cacert "$state/ca.crt" https://127.0.0.1:5279/v1/responses \
    -H @- -H 'Content-Type: application/json' \
    -d '{"input":"Login failed for pear-demo-4827"}'
```

Expect one match, a `mask` decision and `forwarded` set to `false`. Stop the preview with Ctrl+C.

## Use your ChatGPT plan

Run `secretmask codex-config --state-dir "$HOME/.secretmask-demo"` and review the generated settings. Follow the [Codex setup guide](https://github.com/iambipinpaul/SecretMask/blob/main/docs/gateway.md#codex-with-chatgpt-sign-in) to configure the local certificate, confirm the preview and switch to live mode. Codex manages sign-in and refresh.

Run `secretmask --help` for options. Using `--discover` reads the current user's stores across all projects. Use `--file` for a narrower scope. SecretMask rejects `appsettings*.json` and can miss values that were never loaded or have been transformed.

[Report a vulnerability privately](https://github.com/iambipinpaul/SecretMask/security/policy) · [MIT license](https://github.com/iambipinpaul/SecretMask/blob/main/LICENSE)
