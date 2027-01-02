# SecretMask for .NET

SecretMask is a local proxy that masks or blocks known secrets in text sent to AI models. It can discover .NET User Secrets and Aspire development secrets, or read trusted JSON files you choose. Only requests routed through the proxy are checked.

## Try the installed tool offline

Save this fictional example as `demo.json` in a temporary directory.

```json
{"Password":"pear-demo-4827"}
```

From that directory, start the local preview.

```sh
secretmask --file demo.json --preview
```

In a second terminal, send a test request. No account or API key is needed.

```sh
curl --noproxy '*' -sS http://127.0.0.1:5278/v1/responses \
  -H 'Content-Type: application/json' \
  -d '{"input":"Login failed for pear-demo-4827"}'
```

Expect one match, a `mask` decision and `forwarded` set to `false`. Stop the preview with Ctrl+C.

You can also [try GitHub Copilot CLI, CodeAlta CLI, Grok Build and Claude Code](https://github.com/iambipinpaul/SecretMask/blob/main/docs/clients.md#standalone-preview) without signing in. Use the installed tool in place of `dotnet run --project src -c Release --`. Live calls through these routes require a provider API key. Anthropic Messages blocks matches by default.

Run `secretmask --help` for options. Using `--discover` reads the current user's stores across all projects. Use `--file` for a narrower scope. SecretMask rejects `appsettings*.json` and can miss values that were never loaded or have been transformed.

[Report a vulnerability privately](https://github.com/iambipinpaul/SecretMask/security/policy) · [MIT license](https://github.com/iambipinpaul/SecretMask/blob/main/LICENSE)
