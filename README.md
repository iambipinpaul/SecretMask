# SecretMask for .NET

Mask **.NET User Secrets** and **Aspire development secrets** in Codex requests inside your Dev Container. Your app keeps the original values.

`Login failed for pear-demo-4827` → `Login failed for [SECRET]`

> [!WARNING]
> Secrets can still leak. SecretMask only checks requests routed through it and can miss unknown or transformed values. Test with fictional data.

## Add to your Dev Container

Paste this into a new `.devcontainer/devcontainer.json` and rebuild. It shows **all eight defaults**. No registry login required.

Already have a container? Keep your [supported image and non-root user](features/README.md#start-with-preview) and merge the Feature and startup settings below.

```json
{
  "image": "mcr.microsoft.com/devcontainers/dotnet:11.0-resolute",
  "remoteUser": "vscode",
  "features": {
    "ghcr.io/iambipinpaul/secretmask-features/secretmask:0.1": {
      "mode": "preview",
      "configureCodex": true,
      "allowEmptySecrets": true,
      "allowRemovedSecretFiles": true,
      "nativeAot": false,
      "smartMatching": false,
      "smartKeys": "",
      "agentNamespace": ""
    }
  },
  "waitFor": "postStartCommand",
  "portsAttributes": {
    "5279": { "onAutoForward": "ignore" }
  }
}
```

**Preview first.** Run `secretmask-gateway status` inside the container. Expect `SecretMask preview healthy`. Preview uses fictional secrets and sends no model requests upstream.

**[Go live](features/README.md#use-live-mode).** Change `"mode": "preview"` to `"mode": "live"` and rebuild. Install Codex separately, sign in with ChatGPT and verify your stores are available inside the container. Keep port `5279` private.

## Feature options

You can omit any option to keep its default. Rebuild after changes. **Never put secret values in this file.**

| Option | Default | What it controls |
| --- | --- | --- |
| `mode` | `"preview"` | Preview stays offline. `"live"` forwards supported requests to OpenAI after filtering. |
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
