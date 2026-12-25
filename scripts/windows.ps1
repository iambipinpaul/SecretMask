#requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory, Position = 0)]
    [ValidateSet('install', 'uninstall', 'start', 'stop', 'restart', 'status')]
    [string] $Command,
    [string] $PublishDir = (Join-Path $PSScriptRoot '..\run'),
    [ValidateRange(1, 65535)] [int] $Port = 5279,
    [switch] $Preview
)

$ErrorActionPreference = 'Stop'
if ([Environment]::OSVersion.Platform -ne 'Win32NT') { throw 'Use this script on Windows.' }
if ($Command -ne 'install' -and ($Preview -or $PSBoundParameters.ContainsKey('Port') -or $PSBoundParameters.ContainsKey('PublishDir'))) {
    throw 'Use -Preview, -Port and -PublishDir with install only.'
}

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$sid = $identity.User
$name = "SecretMask-$($sid.Value)"
$root = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'SecretMask'
$app = Join-Path $root 'app'
$state = Join-Path $root 'state'
$binaries = 'SecretMask.dll', 'SecretMask.deps.json', 'SecretMask.runtimeconfig.json'

function Get-MaskTask {
    $item = Get-ScheduledTask -TaskName $name -TaskPath '\' -ErrorAction SilentlyContinue
    if (!$item) { return }
    $account = $item.Principal.UserId
    if ($account -ne $sid.Value) {
        $account = [Security.Principal.NTAccount]::new($account).Translate([Security.Principal.SecurityIdentifier]).Value
    }
    if ($account -ne $sid.Value -or $item.Principal.RunLevel -ne 'Limited' -or
        $item.Description -notlike 'SecretMask | *') {
        throw "An unrelated task already uses $name."
    }
    return $item
}

function Stop-MaskTask {
    if ((Get-MaskTask).State -in 'Running', 'Queued') {
        Stop-ScheduledTask -TaskName $name -TaskPath '\'
        $timeout = [DateTime]::UtcNow.AddSeconds(15)
        while ((Get-MaskTask).State -in 'Running', 'Queued') {
            if ([DateTime]::UtcNow -gt $timeout) { throw 'Timed out stopping SecretMask.' }
            Start-Sleep -Milliseconds 250
        }
    }
}

function Assert-MaskPath([string] $Path) {
    if (Test-Path -LiteralPath $Path) {
        $entry = Get-Item -LiteralPath $Path -Force
        if ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Refusing link at $Path." }
        $owner = (Get-Acl -LiteralPath $Path).GetOwner([Security.Principal.SecurityIdentifier])
        if ($owner.Value -ne $sid.Value) { throw "You do not own $Path." }
    }
}

function Protect-MaskPath([string] $Path, [switch] $File) {
    Assert-MaskPath $Path
    if ($File) {
        if (!(Test-Path -LiteralPath $Path)) { return }
        $acl = [Security.AccessControl.FileSecurity]::new()
        $inherit = 'None'
    } else {
        [void] [IO.Directory]::CreateDirectory($Path)
        $acl = [Security.AccessControl.DirectorySecurity]::new()
        $inherit = 'ContainerInherit, ObjectInherit'
    }
    $acl.SetAccessRuleProtection($true, $false)
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
        $sid, 'FullControl', $inherit, 'None', 'Allow'))
    Set-Acl -LiteralPath $Path -AclObject $acl
}

function Remove-MaskPackage([string] $Path) {
    Assert-MaskPath $Path
    if (!(Test-Path -LiteralPath $Path)) { return }
    foreach ($file in ($binaries + 'demo.json')) {
        $target = Join-Path $Path $file
        Assert-MaskPath $target
        [IO.File]::Delete($target)
    }
    # Never recursively delete unknown files.
    [IO.Directory]::Delete($Path)
}

$task = Get-MaskTask
switch ($Command) {
    'status' {
        if (!$task) { Write-Output 'SecretMask is not installed.'; return }
        $task | Select-Object -Property @('TaskName', 'State', 'Description')
        return
    }
    'stop' { Stop-MaskTask; return }
    'uninstall' {
        Assert-MaskPath $root
        if ($task) {
            Stop-MaskTask
            Unregister-ScheduledTask -TaskName $name -TaskPath '\' -Confirm:$false
        }
        Remove-MaskPackage $app
        Write-Output "Uninstalled. State retained at $state."
        return
    }
    'start' { Start-ScheduledTask -TaskName $name -TaskPath '\'; return }
    'restart' { Stop-MaskTask; Start-ScheduledTask -TaskName $name -TaskPath '\'; return }
}

$principal = [Security.Principal.WindowsPrincipal]::new($identity)
if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Install from a regular, non-elevated PowerShell window.'
}
$dotnet = (Get-Command dotnet.exe -CommandType Application | Select-Object -First 1).Source
$shell = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'
$mode = if ($Preview) { 'offline preview' } else { 'live discovery' }
$arguments = @($dotnet, (Join-Path $app 'SecretMask.dll'), '--chatgpt', '--state-dir', $state, '--port', "$Port")
if ($Preview) { $arguments += '--preview', '--file', (Join-Path $app 'demo.json') }
else { $arguments += '--discover' }
# Pass each argument as a PowerShell literal, including paths with spaces or apostrophes.
$quoted = ($arguments | ForEach-Object { "'" + $_.Replace("'", "''") + "'" }) -join ' '
$launch = '-NoLogo -NoProfile -NonInteractive -WindowStyle Hidden -Command "& ' + $quoted + '; exit $LASTEXITCODE"'
$definition = @{
    Action = New-ScheduledTaskAction -Execute $shell -Argument $launch -WorkingDirectory $app
    Principal = New-ScheduledTaskPrincipal -UserId $sid.Value -LogonType Interactive -RunLevel Limited
    Trigger = New-ScheduledTaskTrigger -AtLogOn -User $sid.Value
    Settings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -ExecutionTimeLimit ([TimeSpan]::Zero) `
        -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
    Description = "SecretMask | $mode | localhost:$Port"
}

Protect-MaskPath $root
Protect-MaskPath $state
Assert-MaskPath $app
foreach ($key in 'ca.crt', 'localhost.crt', 'localhost.key', 'gateway.key') {
    Protect-MaskPath (Join-Path $state $key) -File
}
$stage = Join-Path $root ([IO.Path]::GetRandomFileName())
$backup = Join-Path $root ([IO.Path]::GetRandomFileName())
Protect-MaskPath $stage
try {
    $sources = foreach ($file in $binaries) { Join-Path $PublishDir $file }
    if ($Preview) { $sources += Join-Path $PSScriptRoot '..\examples\demo.json' }
    foreach ($source in $sources) {
        $entry = Get-Item -LiteralPath $source
        if ($entry.PSIsContainer -or ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw "Expected a regular file at $source."
        }
        Copy-Item -LiteralPath $source -Destination $stage
    }
    & $dotnet (Join-Path $stage 'SecretMask.dll') init --state-dir $state | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'SecretMask initialization failed.' }

    # Prepare and validate the replacement before interrupting an existing task.
    Stop-MaskTask
    try {
        if (Test-Path -LiteralPath $app) { [IO.Directory]::Move($app, $backup) }
        [IO.Directory]::Move($stage, $app)
        Register-ScheduledTask -TaskName $name -TaskPath '\' @definition -Force:([bool]$task) | Out-Null
    } catch {
        if (!(Test-Path -LiteralPath $stage)) { [IO.Directory]::Move($app, $stage) }
        if (Test-Path -LiteralPath $backup) { [IO.Directory]::Move($backup, $app) }
        if ($task.State -eq 'Running') { Start-ScheduledTask -TaskName $name -TaskPath '\' }
        throw
    }
    Start-ScheduledTask -TaskName $name -TaskPath '\'
    Remove-MaskPackage $backup
    Write-Output "Registered $name. Requested start in $mode mode on port $Port."
} finally {
    Remove-MaskPackage $stage
}
