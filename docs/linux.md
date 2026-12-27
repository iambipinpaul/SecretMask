# Run SecretMask as a Linux user service

Use this optional installer from the repository root in a Linux login session with Bash, GNU coreutils, systemd and the ASP.NET Core 10 runtime. Run it as your own user without `sudo`. The installer leaves Codex settings and certificate trust stores alone.

## Start with the offline preview

If you are building from source, publish once with the .NET 10 SDK. Skip the publish command if the extracted package already has a `run` directory with the three published files.

```bash
dotnet publish src -c Release -o run --no-self-contained -p:UseAppHost=false
bash scripts/linux.sh install --preview
bash scripts/linux.sh status
```

The preview uses a copy of `examples/demo.json`. It skips secret discovery and makes no calls to the provider. The service starts immediately, starts again when your systemd user session starts and restarts on failure. An active service alone does not confirm that a client has connected.

To print the suggested Codex configuration without editing any settings, run the following command.

```bash
base="${XDG_DATA_HOME:-$HOME/.local/share}/SecretMask"
dotnet "$base/app/SecretMask.dll" codex-config --state-dir "$base/state" --port 5279
```

Follow the [client setup instructions](gateway.md#codex-with-chatgpt-sign-in) to route a test session. Use only the dummy values in the example. Keep the gateway credential and private key out of chat, logs and source control.

## Switch to live forwarding

Reinstall without `--preview` when you want the gateway to discover **all** of your ASP.NET Core User Secrets and Aspire Development stores. The installer calls `init` again to validate and reuse the existing key material, then restarts the service.

```bash
bash scripts/linux.sh install
```

The default publish directory is `run` and the default port is `5279`. To use a different build or port, pass the directory first, for example `bash scripts/linux.sh install ./publish --port 5280 --preview`. Repeat the port and mode options on each install and use the same port for the client.

## Manage the service

```bash
bash scripts/linux.sh status
bash scripts/linux.sh stop
bash scripts/linux.sh start
bash scripts/linux.sh restart
bash scripts/linux.sh uninstall
```

Stopping lasts until the next start or user session. Uninstall disables the service and removes the managed unit and application files. Restore your previous client settings separately if you changed them. The service discards application output. If startup fails, check runtime availability, the selected port and access to the state directory.

| Default location | Contents |
| --- | --- |
| `~/.config/systemd/user/secretmask.service` | Unit managed by the script |
| `~/.local/share/SecretMask/app/` | Published DLL, dependency manifest, runtime configuration and optional demo file |
| `~/.local/share/SecretMask/state/` | `ca.crt`, `localhost.crt`, `localhost.key` and `gateway.key`, retained after uninstall |

The script honors `XDG_CONFIG_HOME` and `XDG_DATA_HOME`. Use the same directories for installation and removal. The state directory is private to your account. Other processes running as your user may still read it.
