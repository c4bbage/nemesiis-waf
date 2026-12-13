<#
.SYNOPSIS
  Automated installer for nemesiis-waf Native IIS Global Module (IIS 7.0 - 10.0).
  Compatible with PowerShell 2.0+ on Windows Server 2008 R2 / 2012 / 2012 R2 / 2016 / 2019 / 2022.
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\install-iis-module.ps1 -NemesIISMode strict -VerifyHost 127.0.0.1 -VerifyPort 80
#>
param(
    [ValidateSet("strict", "observe_quotes", "off")]
    [string]$NemesIISMode = "strict",
    [string]$InspectUrl = "",
    [string]$InspectToken = "",
    [int]$TimeoutMs = 30,
    [string]$InstallDir = "C:\Program Files\nemesiis-waf",
    [string]$LogDir = "C:\ProgramData\nemesiis-waf",
    [string]$VerifyHost = "",
    [int]$VerifyPort = 80,
    [string]$VerifyDomain = ""
)

$ErrorActionPreference = "Stop"

$currentPrincipal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $currentPrincipal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Please run this script as Administrator."
}

$appcmd = "$env:windir\System32\inetsrv\appcmd.exe"
if (-not (Test-Path $appcmd)) {
    throw "IIS appcmd.exe not found at $appcmd. Is IIS installed?"
}

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
function Resolve-Asset([string]$fileName) {
    foreach ($candidate in @(
        (Join-Path $scriptDir "bin\$fileName"),
        (Join-Path $scriptDir "..\bin\$fileName"),
        (Join-Path $scriptDir "out\$fileName"),
        (Join-Path $scriptDir $fileName)
    )) {
        if (Test-Path $candidate) { return $candidate }
    }
    return ""
}

$dll64Src = Resolve-Asset "nemesiis_waf_x64.dll"
$dll32Src = Resolve-Asset "nemesiis_waf_x86.dll"
if ($dll64Src -eq "" -and $dll32Src -eq "") {
    throw "Compiled DLL not found. Build with build.bat or download prebuilt binaries from GitHub Releases."
}

$lockDir = Join-Path $env:TEMP "nemesiis-waf-install.lock"
try {
    New-Item -ItemType Directory -Path $lockDir -ErrorAction Stop | Out-Null
} catch {
    throw "Another install-iis-module instance is already running (lock: $lockDir). Wait for it to finish, or remove $lockDir if a previous run crashed."
}

try {
    $rand = Get-Random -Minimum 1000 -Maximum 9999
    $ts = "$(Get-Date -Format 'yyyyMMdd-HHmmss')-$rand"
    $backupName = "before-nemesiis-waf-$ts"
    & $appcmd add backup $backupName | Out-Null
    Write-Host "[OK] Created IIS config backup: $backupName" -ForegroundColor Cyan

    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    New-Item -ItemType Directory -Force -Path $LogDir | Out-Null
    & icacls $LogDir /grant "SYSTEM:(OI)(CI)F" /grant "Administrators:(OI)(CI)F" /grant "IIS_IUSRS:(OI)(CI)M" | Out-Null

    function Safe-InstallDll([string]$src, [string]$dst) {
        if (Test-Path $dst) {
            $old = "$dst.old.$ts"
            try { Move-Item -Force $dst $old } catch { }
        }
        Copy-Item -Force $src $dst
        & icacls $dst /inheritance:r /grant:r "SYSTEM:F" /grant:r "Administrators:F" /grant:r "IIS_IUSRS:RX" | Out-Null
    }

    $iniPath = Join-Path $InstallDir "nemesiis_waf.ini"
    $hasConfigArgs = $PSBoundParameters.ContainsKey("NemesIISMode") -or
        $PSBoundParameters.ContainsKey("InspectUrl") -or
        $PSBoundParameters.ContainsKey("InspectToken") -or
        $PSBoundParameters.ContainsKey("TimeoutMs")
    if ((Test-Path $iniPath) -and (-not $hasConfigArgs)) {
        Write-Host "[INFO] Existing $iniPath preserved (pass -NemesIISMode/-InspectUrl/-InspectToken to overwrite)." -ForegroundColor Yellow
    } else {
        $iniContent = @"
[nemesiis_waf]
enabled=1
nemesiis_mode=$NemesIISMode
inspect_url=$InspectUrl
inspect_token=$InspectToken
timeout_ms=$TimeoutMs
max_body_bytes=262144
circuit_breaker_failures=5
circuit_breaker_cooldown_sec=30
audit_log_path=$LogDir\audit.jsonl
"@
        Set-Content -Path $iniPath -Value $iniContent -Encoding ASCII
    }
    & icacls $iniPath /inheritance:r /grant:r "SYSTEM:F" /grant:r "Administrators:F" /grant:r "IIS_IUSRS:R" | Out-Null

    & $appcmd uninstall module "NemesIISWaf64" 2>$null | Out-Null
    & $appcmd uninstall module "NemesIISWaf32" 2>$null | Out-Null
    Get-ChildItem -Path $InstallDir -Filter "*.old.*" -ErrorAction SilentlyContinue | ForEach-Object {
        Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue
    }

    if ($dll64Src -ne "") {
        $dst64 = Join-Path $InstallDir "nemesiis_waf_x64.dll"
        Safe-InstallDll $dll64Src $dst64
        & $appcmd install module /name:NemesIISWaf64 /image:"$dst64" /preCondition:bitness64
        if ($LASTEXITCODE -ne 0) { throw "appcmd install module NemesIISWaf64 failed (exit $LASTEXITCODE)" }
        Write-Host "[OK] Registered NemesIISWaf64 (bitness64) -> $dst64" -ForegroundColor Green
    }

    if ($dll32Src -ne "") {
        $dst32 = Join-Path $InstallDir "nemesiis_waf_x86.dll"
        Safe-InstallDll $dll32Src $dst32
        & $appcmd install module /name:NemesIISWaf32 /image:"$dst32" /preCondition:bitness32
        if ($LASTEXITCODE -ne 0) { throw "appcmd install module NemesIISWaf32 failed (exit $LASTEXITCODE)" }
        Write-Host "[OK] Registered NemesIISWaf32 (bitness32) -> $dst32" -ForegroundColor Green
    }

    $initialBackupFile = Join-Path $InstallDir "initial_backup.txt"
    if (-not (Test-Path $initialBackupFile)) {
        Set-Content -Path $initialBackupFile -Value $backupName -Encoding ASCII
    }
    Set-Content -Path (Join-Path $InstallDir "last_backup.txt") -Value $backupName -Encoding ASCII
    Write-Host "[OK] Installed. Emergency 5s bypass: set enabled=0 in $iniPath" -ForegroundColor Green

    if ($VerifyHost -ne "") {
        $verifyScript = Join-Path $scriptDir "verify-iis-module.ps1"
        if (Test-Path $verifyScript) {
            & $verifyScript -TargetHost $VerifyHost -Port $VerifyPort -HostHeader $VerifyDomain -NemesIISMode $NemesIISMode -AuditLogPath "$LogDir\audit.jsonl"
        }
    }
} finally {
    Remove-Item -LiteralPath $lockDir -Force -ErrorAction SilentlyContinue
}
