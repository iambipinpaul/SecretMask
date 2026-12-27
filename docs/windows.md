# Run SecretMask at sign-in on Windows

The optional installer creates one [scheduled task](https://learn.microsoft.com/en-us/windows/win32/taskschd/security-contexts-for-running-tasks) for your account. It starts the local HTTPS gateway immediately and each time you sign in. You can close PowerShell. The task runs under your signed-in account with limited privileges and stores no Windows password.

## Try the offline preview

Open a regular, non-elevated Windows PowerShell 5.1 window in the SecretMask folder. Building requires the .NET 10 SDK. If the package includes the published `run` folder, skip the publish command and use the ASP.NET Core 10 runtime.

```powershell
dotnet publish src -c Release -o run --no-self-contained -p:UseAppHost=false
.\scripts\windows.ps1 install -Preview
.\scripts\windows.ps1 status
```

Preview uses a private copy of `examples\demo.json`. It skips project discovery and sends no requests to the provider. The installer runs `init` to create or validate the gateway credentials. A `Running` task confirms only that Task Scheduler sees an active process. Test routing with fictional data before switching to live mode.

## Connect Codex

The installer leaves your Codex configuration, environment and Windows certificate stores unchanged. Print the suggested user-level configuration with this command.

```powershell
$base = Join-Path $env:LOCALAPPDATA 'SecretMask'
dotnet "$base\app\SecretMask.dll" codex-config --state-dir "$base\state" --port 5279
```

Follow the [client instructions](gateway.md#codex-with-chatgpt-sign-in) using `$base\state\ca.crt` for `CODEX_CA_CERTIFICATE` in the Codex process. A desktop app launched independently may not inherit a variable set in a terminal. Only requests routed through the gateway receive protection.

## Switch to live forwarding

Installing without `-Preview` opts into discovery across **all** of this account's .NET User Secrets and Aspire Development stores. Supported requests can now reach the provider.

```powershell
.\scripts\windows.ps1 install
```

Run `install` again to upgrade or change modes. The script validates the staged build before stopping the existing task and reuses valid credentials. Repeat your chosen mode and port on each install. **Include `-Preview` each time you want to stay offline.** For example, `.\scripts\windows.ps1 install -Preview -PublishDir .\publish -Port 5280` uses another build and port. Match the port in the client configuration.

## Manage the task

| Command | Effect |
| --- | --- |
| `.\scripts\windows.ps1 status` | Shows the task state, mode and port. |
| `.\scripts\windows.ps1 stop` | Stops the task until you start it or sign in again. |
| `.\scripts\windows.ps1 start` | Starts the installed task with its saved options. |
| `.\scripts\windows.ps1 restart` | Restarts the task and clears in-memory matches. |
| `.\scripts\windows.ps1 uninstall` | Removes the scheduled task and app files. Keeps the state directory. |

The task name is `SecretMask-` followed by your Windows security identifier. It uses a hidden PowerShell window and writes no application log files. Task Scheduler can record launch and exit information. It retries a failed run up to three times at one-minute intervals. If startup fails, check the installed runtime, availability of the port and access to the selected files.

Restore your previous client settings before uninstalling. Clients still pointed at the stopped gateway will fail to connect.

## Installed files

- `%LOCALAPPDATA%\SecretMask\app` holds the DLL, dependency manifest, runtime configuration and, in preview, the demo file.
- `%LOCALAPPDATA%\SecretMask\state` holds `ca.crt`, `localhost.crt`, `localhost.key` and `gateway.key`. Keep them together and keep the keys private. The installer restricts file access to your account. Other processes running as you can still access these files.
