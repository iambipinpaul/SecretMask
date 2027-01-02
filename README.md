# SecretMask for .NET

Protect **.NET User Secrets** and **Aspire development secrets** in requests from Codex, GitHub Copilot CLI, CodeAlta, Grok Build and Claude Code. Your app keeps the original values.

`Login failed for pear-demo-4827` → `Login failed for [SECRET]`

> [!WARNING]
> Secrets can still leak. SecretMask only checks requests routed through it and can miss unknown or transformed values. Test with fictional data.

**Trying another client?** [Run a local preview without signing in](docs/clients.md). Codex keeps its ChatGPT route. Grok Build uses the Grok API. Copilot CLI and CodeAlta can use the OpenAI API. Claude Code uses the Anthropic API and blocks matches by default. Live API use has separate billing.

## Add to your Dev Container

Merge this into your existing `.devcontainer/devcontainer.json` and rebuild. No registry login required.

**Live mode** in this Codex example forwards filtered requests to OpenAI, even if no secrets are loaded. For a complete configuration that stays offline, see [Start with preview](features/README.md#start-with-preview).

```json
{
  "features": {
    "ghcr.io/iambipinpaul/secretmask-features/secretmask:0.1": {
      "mode": "live",
      "nativeAot": true
    }
  }
}
```

[Set up Codex and your secret stores](features/README.md#use-live-mode) inside the container. Keep port `5279` private. Run `secretmask-gateway status` and check for `SecretMask live healthy` and any empty-store warnings.

## Feature options

You can omit any option to keep its default. Rebuild after changes. **Never put secret values in this file.**

| Option | Default | What it controls |
| --- | --- | --- |
| `mode` | `"preview"` | Preview stays offline. `"live"` forwards supported requests to the selected provider after filtering. |
| `configureCodex` | `true` | Creates a Codex config only if missing. Set to `false` for [manual setup](features/README.md#ssh-and-provider-settings). |
| `apiClients` | `false` | Enables [Copilot CLI, CodeAlta, Grok Build and Claude Code](features/README.md#use-other-clients) on the same private HTTPS gateway. |
| `maskAnthropic` | `false` | With `apiClients`, try experimental masking on Anthropic requests. Rewriting signed messages can break a conversation. |
| `allowEmptySecrets` | `true` | Live requests can proceed when a scan finds no secrets. Set to `false` to require at least one. |
| `allowRemovedSecretFiles` | `true` | Live requests can continue if a store disappears. Set to `false` to [require previously seen files](features/README.md#use-live-mode). |
| `nativeAot` | `false` | Set to `true` to install the [Native AOT build](features/README.md#choosing-a-build). |
| `smartMatching` | `false` | Set to `true` for [word-aware matching](features/README.md#optional-smart-matching) on paths listed in `smartKeys`. |
| `smartKeys` | `""` | Comma-separated public setting paths, such as `Display:Mode,UI:Theme`. An empty list keeps strict matching. |
| `agentNamespace` | `""` | Leave empty for built-in namespaces. Set a trusted [Codex V2 namespace](docs/gateway.md#numbers-in-codex-history) for `wait_agent` replay. |

**Using mounted secrets?** Set both `allowEmptySecrets` and `allowRemovedSecretFiles` to `false` to block live requests if the scan is empty or a required store disappears.

Outside a container, you can also [run SecretMask standalone](docs/gateway.md#offline-quickstart).

[Feature guide](features/README.md) · [Security limits](docs/gateway.md#limits-and-trust) · [Report a vulnerability](SECURITY.md) · [Contribute](CONTRIBUTING.md) · [MIT](LICENSE)
