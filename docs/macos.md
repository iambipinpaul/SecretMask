# Run SecretMask at login on macOS

This installs one background service for your macOS account. It runs the ChatGPT gateway on loopback, starts when you log in, and retries after a failed exit. Closing Terminal or reopening Codex leaves the service running. It does not change Codex settings, environment variables or system certificate trust.

## Try it with fictional data

From the SecretMask folder, open Terminal as your normal user. Use the .NET 10 SDK to publish from source. If your download already contains the published `run/` folder, skip the publish command and make sure the ASP.NET Core 10 runtime is on your `PATH`.

```sh
dotnet publish src -c Release -o run --no-self-contained -p:UseAppHost=false
./scripts/macos.sh install --preview
./scripts/macos.sh status
```

Preview reads only a private copy of `examples/demo.json` and forwards no requests upstream. The installer runs `init` on every install to create or validate the local credentials. A PID means the process is running. Use the [gateway instructions](gateway.md#codex-with-chatgpt-sign-in) to check the actual client connection with fictional data.

To see the launch configuration before installing, run `./scripts/macos.sh render-plist --preview`. This prints XML without creating files or starting the agent.

## Connect Codex

The command below prints the suggested user-level TOML. It leaves your settings untouched.

```sh
base="$HOME/Library/Application Support/SecretMask"
dotnet "$base/app/SecretMask.dll" codex-config --state-dir "$base/state" --port 5279
```

Follow the [client setup](gateway.md#codex-with-chatgpt-sign-in) for the gateway and its certificate. Use `$base/state/ca.crt` for `CODEX_CA_CERTIFICATE` in the **Codex process**. An app started from the Dock may not inherit a variable set in Terminal. Keep `localhost.key` and `gateway.key` private. Never paste either key into a prompt. The gateway only handles requests routed to it.

After reviewing the settings and fully quitting the app, you can pass the certificate path to a new app process. This example assumes your desktop application is named ChatGPT. Use the installed application name if it differs.

```sh
open --env "CODEX_CA_CERTIFICATE=$base/state/ca.crt" -a ChatGPT
```

Verify the preview reply in a new local chat. Desktop inheritance can vary by version. To check the CLI separately, launch `CODEX_CA_CERTIFICATE="$base/state/ca.crt" codex` from the same terminal. The public certificate path does not contain your private key.

## Switch to live forwarding

Install again without `--preview` to enable discovery across this account’s .NET User Secrets and Aspire Development stores. Live mode forwards supported requests to the provider. The [coverage and limits](gateway.md#limits-and-trust) apply across all projects.

```sh
./scripts/macos.sh install
```

The default source is `run/`, and the default port is `5279`. To choose another published build and port, run `./scripts/macos.sh install /path/to/published --port 5280`. Use the same port in `codex-config` and in the client. For upgrades, publish the new version and repeat the install command with your intended mode and port. **Include `--preview` each time you want to stay offline.**

## Manage the service

| Command | Effect |
| --- | --- |
| `./scripts/macos.sh status` | Shows whether the agent is loaded, its PID if running, and the last exit status. |
| `./scripts/macos.sh stop` | Stops the service until you start it or log in again. |
| `./scripts/macos.sh start` | Starts the installed service with its saved mode and port. |
| `./scripts/macos.sh restart` | Restarts the service and clears in-memory matches. |
| `./scripts/macos.sh uninstall` | Unloads the agent and removes its launch file and installed app files. Credentials stay in place. |

If the PID is repeatedly missing, check the port, the installed runtime and, in live mode, the secret files. The agent discards standard output and error. To change the path to `dotnet`, repeat the install with that executable on `PATH`. The installer validates the staged files before replacing a running service and attempts to restore the previous files if registration fails.

Restore your prior client configuration before uninstalling. Clients still pointed at a stopped gateway will fail to connect.

### Installed files

- `~/Library/LaunchAgents/local.secretmask.gateway.plist` holds the launch arguments.
- `~/Library/Application Support/SecretMask/app/` contains the published DLL, its two .NET configuration files and, in preview, the fictional example.
- `~/Library/Application Support/SecretMask/state/` contains `ca.crt`, `localhost.crt`, `localhost.key` and `gateway.key`. Keep these together. Reinstalling reuses a valid set.
