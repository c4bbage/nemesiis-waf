<#
.SYNOPSIS
  Safe uninstaller & rollback script for nemesiis-waf Native IIS Global Module.
  Compatible with PowerShell 2.0+ on Windows Server 2008 R2 / 2012 / 2012 R2 / 2016 / 2019 / 2022.
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\uninstall-iis-module.ps1 -RecycleAppPools
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\uninstall-iis-module.ps1 -RestoreBackup "before-nemesiis-waf-20261211-180000-1234"
#>
param(
    [string]$InstallDir = "C:\Program Files\nemesiis-waf",
    [switch]$RecycleAppPools,
    [switch]$PurgeFiles,
    [string]$RestoreBackup = ""
)

$ErrorActionPreference = "Stop"

$currentPrincipal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $currentPrincipal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Please run this script as Administrator."
}

$appcmd = "$env:windir\System32\inetsrv\appcmd.exe"
if (-not (Test-Path $appcmd)) {
    throw "IIS appcmd.exe not found at $appcmd"
}

$iniPath = Join-Path $InstallDir "nemesiis_waf.ini"
if (Test-Path $iniPath) {
    Set-Content -Path $iniPath -Value "[nemesiis_waf]`r`nenabled=0`r`nnemesiis_mode=off" -Encoding ASCII
    Write-Host "[OK] Disabled module via $iniPath (enabled=0)" -ForegroundColor Yellow
}

if ($RestoreBackup -ne "") {
    & $appcmd restore backup $RestoreBackup
    if ($LASTEXITCODE -ne 0) { throw "appcmd restore backup '$RestoreBackup' failed (exit $LASTEXITCODE)" }
    Write-Host "[OK] Restored IIS configuration snapshot: $RestoreBackup" -ForegroundColor Green
} else {
    & $appcmd uninstall module "NemesIISWaf64" 2>$null | Out-Null
    & $appcmd uninstall module "NemesIISWaf32" 2>$null | Out-Null
    Write-Host "[OK] Unregistered NemesIISWaf64 and NemesIISWaf32 from IIS." -ForegroundColor Green
}

if ($RecycleAppPools -or $PurgeFiles) {
    $pools = & $appcmd list apppool /state:Started /text:name 2>$null
    foreach ($pool in $pools) {
        if ($pool -and $pool.Trim() -ne "") {
            & $appcmd recycle apppool /apppool.name:"$($pool.Trim())" 2>$null | Out-Null
            Write-Host "[OK] Recycled AppPool: $($pool.Trim())" -ForegroundColor Cyan
        }
    }
    Start-Sleep -Seconds 3
}

$remaining = & $appcmd list module 2>$null | Select-String -Pattern "NemesIISWaf"
if ($remaining) {
    Write-Warning "NemesIISWaf still appears in appcmd list module: $remaining"
} else {
    Write-Host "[PASS] Verified NemesIISWaf64 / NemesIISWaf32 removed from IIS." -ForegroundColor Green
}

if ($PurgeFiles -and (Test-Path $InstallDir)) {
    try {
        Remove-Item -Recurse -Force -Path $InstallDir
        Write-Host "[OK] Removed $InstallDir" -ForegroundColor Green
    } catch {
        Write-Warning "Some DLL files are still locked by draining w3wp.exe; delete $InstallDir once old workers exit."
    }
}
