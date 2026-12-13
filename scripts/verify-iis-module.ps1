<#
.SYNOPSIS
  Automated raw-TCP acceptance test suite for nemesiis-waf Native IIS Global Module.
  Compatible with PowerShell 2.0+ on Windows Server 2008 R2 / 2012 / 2012 R2 / 2016 / 2019 / 2022.
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\verify-iis-module.ps1 -TargetHost 127.0.0.1 -Port 80 -HostHeader "example.com"
#>
param(
    [string]$TargetHost = "127.0.0.1",
    [int]$Port = 80,
    [string]$HostHeader = "",
    [ValidateSet("strict", "observe_quotes", "off")]
    [string]$NemesIISMode = "strict",
    [string]$AuditLogPath = "C:\ProgramData\nemesiis-waf\audit.jsonl",
    [int]$TimeoutMs = 5000
)

$ErrorActionPreference = "Stop"

if ($HostHeader -eq "") { $HostHeader = $TargetHost }

function Send-RawHttpRequest([string]$rawTarget) {
    $client = New-Object System.Net.Sockets.TcpClient
    $client.ReceiveTimeout = $TimeoutMs
    $client.SendTimeout = $TimeoutMs
    try {
        $client.Connect($TargetHost, $Port)
        $stream = $client.GetStream()
        $req = "GET $rawTarget HTTP/1.1`r`nHost: $HostHeader`r`nUser-Agent: nemesiis-waf-verify/1.0`r`nConnection: close`r`n`r`n"
        $bytes = [System.Text.Encoding]::ASCII.GetBytes($req)
        $stream.Write($bytes, 0, $bytes.Length)
        $stream.Flush()

        $ms = New-Object System.IO.MemoryStream
        $buf = New-Object byte[] 4096
        while ($true) {
            try {
                $n = $stream.Read($buf, 0, $buf.Length)
                if ($n -le 0) { break }
                $ms.Write($buf, 0, $n)
                if ($ms.Length -gt 65536) { break }
            } catch {
                break
            }
        }
        $text = [System.Text.Encoding]::UTF8.GetString($ms.ToArray())
        $statusCode = 0
        if ($text -match '^HTTP/\d\.\d\s+(\d{3})') {
            $statusCode = [int]$matches[1]
        }
        $isWafBlock = ($text -match '"error"\s*:\s*"blocked_by_waf"') -and ($text -match '"module"\s*:\s*"nemesiis_waf"')
        return New-Object PSObject -Property @{
            StatusCode = $statusCode
            IsWafBlock = $isWafBlock
        }
    } finally {
        $client.Close()
    }
}

$passed = 0
$failed = 0

function Check-Case([string]$name, [string]$rawTarget, [bool]$expectWafBlock, [bool]$allowHttpSys400 = $false) {
    $res = Send-RawHttpRequest $rawTarget
    if ($expectWafBlock) {
        if ($res.StatusCode -eq 403 -and $res.IsWafBlock) {
            Write-Host "[PASS] $name -> HTTP 403 (blocked_by_waf)" -ForegroundColor Green
            $script:passed++
        } elseif ($allowHttpSys400 -and $res.StatusCode -eq 400) {
            Write-Host "[PASS] $name -> HTTP 400 (rejected upstream by HTTP.sys kernel)" -ForegroundColor Green
            $script:passed++
        } else {
            Write-Host "[FAIL] $name -> expected HTTP 403 blocked_by_waf, got HTTP $($res.StatusCode) (isWafBlock=$($res.IsWafBlock))" -ForegroundColor Red
            $script:failed++
        }
    } else {
        if ($res.StatusCode -gt 0 -and (-not $res.IsWafBlock)) {
            Write-Host "[PASS] $name -> HTTP $($res.StatusCode) (passed WAF untouched)" -ForegroundColor Green
            $script:passed++
        } else {
            Write-Host "[FAIL] $name -> expected pass without WAF block, got HTTP $($res.StatusCode) (isWafBlock=$($res.IsWafBlock))" -ForegroundColor Red
            $script:failed++
        }
    }
}

Write-Host "=== nemesiis-waf Automated Acceptance Suite (${TargetHost}:${Port}, Host=$HostHeader, mode=$NemesIISMode) ===" -ForegroundColor Cyan

$appcmd = "$env:windir\System32\inetsrv\appcmd.exe"
if (Test-Path $appcmd) {
    $modList = & $appcmd list module 2>$null | Select-String -Pattern "NemesIISWaf"
    if ($modList) {
        Write-Host "[PASS] IIS global module registered: $($modList -join '; ')" -ForegroundColor Green
        $passed++
    } else {
        Write-Host "[FAIL] NemesIISWaf64/NemesIISWaf32 not found in appcmd list module" -ForegroundColor Red
        $failed++
    }
}

# Benign traffic MUST pass untouched
Check-Case "Benign root (/)" "/" $false
Check-Case "Benign dotted filename" "/files/report.v1...final.pdf" $false
Check-Case "Benign UTF-8 Chinese path" "/docs/%E5%85%AC%E5%91%8A.aspx" $false
Check-Case "Benign Unicode quote in query only" "/search.aspx?q=%E2%80%9Chello%E2%80%9D" $false

# NemesIIS attack vectors
$expectQuoteBlock = ($NemesIISMode -eq "strict")
$expectTravBlock  = ($NemesIISMode -ne "off")

Check-Case "NemesIIS UTF-8 quote (%e2%80%9c)" "/a/%e2%80%9c/x.aspx" $expectQuoteBlock
Check-Case "NemesIIS UTF-8 codegen breakout (%22,0)%c2%85)" "/a/%22,0)%c2%85/x.aspx" $expectTravBlock
Check-Case "NemesIIS IIS %u quote (%u201d)" "/a/%u201d/x.aspx" $expectQuoteBlock $true
Check-Case "NemesIIS ASCII-quote breakout (%22,0)%0a)" "/a/%22,0)%0a/x.aspx" $expectTravBlock $true
Check-Case "NemesIIS CP1252-quote breakout (%93,0)%85)" "/a/%93,0)%85/x.aspx" $expectTravBlock $true
Check-Case "NemesIIS query backslash traversal (%5c..%5c)" "/a/x.aspx?p=%5c..%5c..%5cx" $expectTravBlock
Check-Case "NemesIIS double-encoded backslash (%255c..)" "/a/x.aspx?p=%255c..%255c..%255cx" $expectTravBlock

if ($expectTravBlock) {
    if ((Test-Path $AuditLogPath) -and ((Get-Content $AuditLogPath -ErrorAction SilentlyContinue | Select-String -Pattern '"action":"BLOCK"') -ne $null)) {
        Write-Host "[PASS] Audit log verified: $AuditLogPath contains BLOCK records" -ForegroundColor Green
        $passed++
    } else {
        Write-Host "[FAIL] Audit log missing or contains no BLOCK records: $AuditLogPath" -ForegroundColor Red
        $failed++
    }
}

Write-Host ""
Write-Host "Summary: PASSED=$passed FAILED=$failed" -ForegroundColor $(if ($failed -eq 0) { "Green" } else { "Red" })
if ($failed -gt 0) { exit 1 }
exit 0
