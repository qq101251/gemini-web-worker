<#
.SYNOPSIS
    Idempotent Windows installer for gemini-web-worker.

.DESCRIPTION
    - Installs `web-worker.cmd` into <HomeDir>\.local\bin pointing to this repository's tools\web_worker.py.
    - Initializes <HomeDir>\.orca\gemini-web-worker\config.json with a cryptographically random 32-byte
      secret_path and minimal current-user NTFS ACL (NEVER overwrites an existing config file).
    - Optionally installs the AI skill (`-InstallSkill`) without clobbering existing customizations
      unless `-ForceSkill` is explicitly passed.
    - Optionally registers a logon Scheduled Task (`-RegisterStartup`, add `-NoTunnel` for Cloudflare Tunnel).
    - Never modifies Windows Firewall, Clash/VPN, or unrelated system services.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\install.ps1 -InstallSkill

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\install.ps1 -InstallSkill -RegisterStartup -NoTunnel
#>
[CmdletBinding()]
param(
    [switch]$InstallSkill,
    [switch]$ForceSkill,
    [switch]$RegisterStartup,
    [switch]$NoTunnel,
    [ValidateSet('bridge', 'dc')]
    [string]$Backend = 'bridge',
    [string]$HomeDir = '',
    [string]$ConfigPath = '',
    [string]$BinDir = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Resolve-PythonCommand {
    $candidates = @(
        @{ Exe = 'python'; PrefixArgs = @() },
        @{ Exe = 'py';     PrefixArgs = @('-3') }
    )
    foreach ($cand in $candidates) {
        $cmd = Get-Command $cand.Exe -ErrorAction SilentlyContinue
        if (-not $cmd) { continue }
        $checkArgs = @() + $cand.PrefixArgs + @('-B', '-c', 'import sys; print(sys.executable); raise SystemExit(0 if sys.version_info >= (3, 11) else 1)')
        $out = & $cmd.Source @checkArgs 2>$null
        if ($LASTEXITCODE -eq 0 -and $out) {
            return @{
                Invocation = $cand.Exe
                PrefixArgs = $cand.PrefixArgs
                Executable = ($out | Select-Object -First 1).Trim()
            }
        }
    }
    throw 'Python 3.11+ was not found on PATH. Please install Python 3.11+ first.'
}

function New-RandomHexToken {
    param([int]$ByteCount = 32)
    $bytes = New-Object byte[] $ByteCount
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $rng.GetBytes($bytes)
    } finally {
        $rng.Dispose()
    }
    return (-join ($bytes | ForEach-Object { $_.ToString('x2') }))
}

$kitDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$webWorkerPy = Join-Path $kitDir 'tools\web_worker.py'
$serviceKeeperPy = Join-Path $kitDir 'tools\service_keeper.py'
$skillSrc = Join-Path $kitDir 'skill\gemini-web-worker\SKILL.md'

if (-not (Test-Path -LiteralPath $webWorkerPy)) {
    throw "Missing tool script: $webWorkerPy"
}

$pyInfo = Resolve-PythonCommand
Write-Host "[ok] Python 3.11+ detected: $($pyInfo.Executable)"

if ([string]::IsNullOrWhiteSpace($HomeDir)) {
    $HomeDir = $env:USERPROFILE
}
if ([string]::IsNullOrWhiteSpace($BinDir)) {
    $BinDir = Join-Path $HomeDir '.local\bin'
}
if ([string]::IsNullOrWhiteSpace($ConfigPath)) {
    if (-not [string]::IsNullOrWhiteSpace($env:GWW_CONFIG)) {
        $ConfigPath = $env:GWW_CONFIG
    } else {
        $ConfigPath = Join-Path $HomeDir '.orca\gemini-web-worker\config.json'
    }
}

# 1. Install web-worker.cmd wrapper
New-Item -ItemType Directory -Force -Path $BinDir | Out-Null
$cmdPath = Join-Path $BinDir 'web-worker.cmd'
$prefixStr = if ($pyInfo.PrefixArgs.Count -gt 0) { ($pyInfo.PrefixArgs -join ' ') + ' ' } else { '' }
$cmdLines = @(
    '@echo off'
    'setlocal'
    "$($pyInfo.Invocation) $prefixStr-B `"$webWorkerPy`" %*"
)
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText($cmdPath, ($cmdLines -join "`r`n") + "`r`n", $utf8NoBom)
Write-Host "[ok] Installed CLI wrapper: $cmdPath"

# 2. Initialize config.json if absent (never overwrite existing config)
if (Test-Path -LiteralPath $ConfigPath) {
    Write-Host "[skip] Existing config preserved (not overwritten): $ConfigPath"
} else {
    $cfgDir = Split-Path -Parent $ConfigPath
    New-Item -ItemType Directory -Force -Path $cfgDir | Out-Null
    $token = New-RandomHexToken -ByteCount 32
    $secretPath = "/mcp/$token"
    $publicUrl = if ($Backend -eq 'bridge') { "https://mcp.example.com$secretPath" } else { '' }
    $stateDir = Join-Path $cfgDir 'state'

    $cfgObj = [ordered]@{
        local_host      = '127.0.0.1'
        local_port      = 18791
        remote_ssh_host = ''
        remote_port     = 18791
        secret_path     = $secretPath
        public_url      = $publicUrl
        bridge_app_name = 'Orca Local Worktree Bridge'
        dc_app_name     = 'Desktop Commander Remote Mcp'
        state_dir       = $stateDir
        default_backend = $Backend
        default_model   = 'neon'
        accounts        = @(0, 1)
    }
    $jsonText = ($cfgObj | ConvertTo-Json -Depth 5) + "`n"
    [System.IO.File]::WriteAllText($ConfigPath, $jsonText, $utf8NoBom)
    Write-Host "[ok] Created config with 32-byte random secret_path: $ConfigPath"

    # Tighten NTFS ACL to current user only
    try {
        $currentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
        & icacls $ConfigPath /inheritance:r /grant:r "${currentUser}:(F)" | Out-Null
        if ($LASTEXITCODE -eq 0) {
            Write-Host "[ok] Applied current-user minimal NTFS ACL on $ConfigPath"
        } else {
            Write-Warning "icacls returned exit code $LASTEXITCODE on $ConfigPath (non-NTFS volume or restricted ACL)."
        }
    } catch {
        Write-Warning "Could not apply NTFS ACL on ${ConfigPath}: $_"
    }
}

# 3. Optional skill install
if ($InstallSkill) {
    if (-not (Test-Path -LiteralPath $skillSrc)) {
        throw "Missing skill source: $skillSrc"
    }
    $skillDstDir = Join-Path $HomeDir '.agents\skills\gemini-web-worker'
    $skillDst = Join-Path $skillDstDir 'SKILL.md'
    if ((Test-Path -LiteralPath $skillDst) -and (-not $ForceSkill)) {
        Write-Host "[skip] Existing skill preserved (pass -ForceSkill to overwrite): $skillDst"
    } else {
        New-Item -ItemType Directory -Force -Path $skillDstDir | Out-Null
        Copy-Item -LiteralPath $skillSrc -Destination $skillDst -Force
        Write-Host "[ok] Installed skill: $skillDst"
    }
}

# 4. Optional Windows startup scheduled task (explicit opt-in only)
if ($RegisterStartup) {
    if (-not (Test-Path -LiteralPath $serviceKeeperPy)) {
        throw "Missing keeper script: $serviceKeeperPy"
    }
    $pyDir = Split-Path -Parent $pyInfo.Executable
    $pythonw = Join-Path $pyDir 'pythonw.exe'
    $taskExe = if (Test-Path -LiteralPath $pythonw) { $pythonw } else { $pyInfo.Executable }
    $taskArgs = "-B `"$serviceKeeperPy`" --config `"$ConfigPath`""
    if ($NoTunnel) {
        $taskArgs += ' --no-tunnel'
    }
    $currentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    $action = New-ScheduledTaskAction -Execute $taskExe -Argument $taskArgs -WorkingDirectory $kitDir
    $trigger = New-ScheduledTaskTrigger -AtLogOn -User $currentUser
    $settings = New-ScheduledTaskSettingsSet `
        -AllowStartIfOnBatteries `
        -DontStopIfGoingOnBatteries `
        -ExecutionTimeLimit ([TimeSpan]::Zero) `
        -RestartCount 3 `
        -RestartInterval (New-TimeSpan -Minutes 1)
    Register-ScheduledTask `
        -TaskName 'GeminiWebWorkerBridge' `
        -Action $action `
        -Trigger $trigger `
        -Settings $settings `
        -Description 'Keep local Gemini web-worker isolated MCP bridge alive.' `
        -Force | Out-Null
    Write-Host "[ok] Registered logon Scheduled Task 'GeminiWebWorkerBridge' ($taskExe $taskArgs)"
}

# 5. Verify CLI wrapper works
& $cmdPath --help | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw "Verification failed: '$cmdPath --help' exited with code $LASTEXITCODE"
}
Write-Host "[ok] Verified: web-worker --help exited 0"

# 6. PATH hint (do not silently mutate machine/user registry)
$pathEntries = ($env:PATH -split ';') | ForEach-Object { $_.Trim().TrimEnd('\') }
$normBin = $BinDir.TrimEnd('\')
if ($pathEntries -notcontains $normBin) {
    Write-Host ""
    Write-Host "[hint] '$BinDir' is not currently in PATH."
    Write-Host "       To add it permanently for your user account, run:"
    Write-Host "       `$u = [string][Environment]::GetEnvironmentVariable('Path', 'User'); [Environment]::SetEnvironmentVariable('Path', (`$u.TrimEnd(';') + ';$BinDir').TrimStart(';'), 'User')"
}

Write-Host ""
Write-Host "Next steps:"
Write-Host "  1. Edit $ConfigPath to set your real 'accounts' indices and 'public_url' (or set default_backend='dc')."
Write-Host "  2. Follow README.md (Route A or Route B) to bind the custom MCP app in Gemini Web."
Write-Host "  3. Run: web-worker doctor --json"
