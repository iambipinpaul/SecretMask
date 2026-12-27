# SecretMask for .NET

Mask **.NET User Secrets** and **Aspire development secrets** in Codex requests inside your Dev Container. Your app keeps the original values.

`Login failed for pear-demo-4827` → `Login failed for [SECRET]`

> [!WARNING]
> Secrets can still leak. SecretMask only checks requests routed through it and can miss unknown or transformed values. Test with fictional data.

## Add to your Dev Container

Use a non-root user on [supported Linux images](features/README.md#start-with-preview) (x64 or Arm64). Merge this into `.devcontainer/devcontainer.json` and rebuild. No registry login required.

```json
{
  "features": {
    "ghcr.io/iambipinpaul/secretmask-features/secretmask:0.1": {}
  },
  "waitFor": "postStartCommand",
  "portsAttributes": {
    "5279": { "onAutoForward": "ignore" }
  }
}
```

**Preview first.** Run `secretmask-gateway status` inside the container. Expect `SecretMask preview healthy`. Preview uses fictional secrets and sends no model requests upstream.

**[Go live](features/README.md#use-live-mode).** Sign in to Codex with ChatGPT, make your stores available inside the container, then replace `{}` with `{ "mode": "live" }` and rebuild. Keep port `5279` private.

Outside a container, you can also [run SecretMask standalone](docs/gateway.md#offline-quickstart).

[Feature guide](features/README.md) · [Security limits](docs/gateway.md#limits-and-trust) · [Report a vulnerability](SECURITY.md) · [Contribute](CONTRIBUTING.md) · [MIT](LICENSE)
