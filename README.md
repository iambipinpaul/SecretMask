# SecretMask for .NET

Mask **.NET User Secrets** and **Aspire development secrets** in Codex requests inside your Dev Container. Your app keeps the original values.

**Use Codex with ChatGPT sign-in.** SecretMask has no provider API-key mode. Connecting VS Code or Rider to the container does not route GitHub Copilot or other IDE assistants through SecretMask.

`Login failed for pear-demo-4827` → `Login failed for [SECRET]`

> [!WARNING]
> Secrets can still leak. SecretMask only checks requests routed through it and can miss unknown or transformed values. Test with fictional data.

## Add to your Dev Container

Merge this into your existing `.devcontainer/devcontainer.json` and rebuild. No registry login required.

**Live mode** forwards filtered requests to the first-party ChatGPT Codex backend, even if no secrets are loaded. For a complete configuration that stays offline, see [Start with preview](features/README.md#start-with-preview).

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

[Set up Codex and your secret stores](features/README.md#use-live-mode) inside the container. Keep port `5279` private. Run `secretmask-gateway status` and `codex login status`. Check for `SecretMask live healthy`, a ChatGPT login and any empty-store warnings. [Upgrading from 0.1.43 or an older profile](features/README.md#upgrading) requires a check of the Codex login setting.

## Feature options

You can omit any option to keep its default. Rebuild after changes. **Never put secret values in this file.**

| Option | Default | What it controls |
| --- | --- | --- |
| `mode` | `"preview"` | Preview stays offline. `"live"` forwards filtered requests using ChatGPT sign-in. |
| `configureCodex` | `true` | Creates a Codex config only if missing. Set to `false` for [manual setup](features/README.md#ssh-and-provider-settings). |
| `allowEmptySecrets` | `true` | Live requests can proceed when a scan finds no secrets. Set to `false` to require at least one. |
| `allowRemovedSecretFiles` | `true` | Live requests can continue if a store disappears. Set to `false` to [require previously seen files](features/README.md#use-live-mode). |
| `nativeAot` | `false` | Set to `true` to install the [Native AOT build](features/README.md#choosing-a-build). |
| `smartMatching` | `false` | Set to `true` for [word-aware matching](features/README.md#optional-smart-matching) on paths listed in `smartKeys`. |
| `smartKeys` | `""` | Comma-separated public setting paths, such as `Display:Mode,UI:Theme`. An empty list keeps strict matching. |
| `agentNamespace` | `""` | Leave empty for built-in namespaces. Set a trusted [Codex V2 namespace](docs/gateway.md#numbers-in-codex-history) for `wait_agent` replay. |

**Using mounted secrets?** Set both `allowEmptySecrets` and `allowRemovedSecretFiles` to `false` to block live requests if the scan is empty or a required store disappears.

Outside a container, you can also [run SecretMask standalone](docs/gateway.md#offline-quickstart).

[Feature guide](features/README.md) · [Security limits](docs/gateway.md#limits-and-trust) · [Report a vulnerability](SECURITY.md) · [Contribute](CONTRIBUTING.md) · [MIT](LICENSE)
