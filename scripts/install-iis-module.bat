@echo off
setlocal enabledelayedexpansion

REM Zero-PowerShell installer for nemesiis-waf Native IIS Global Module.
REM Runs natively on Windows Server 2008 / 2008 R2 / 2012 / 2012 R2 / 2016 / 2019 / 2022
REM using only built-in cmd.exe, appcmd.exe, and icacls.exe.
REM
REM Usage:
REM   install-iis-module.bat [strict|observe_quotes|off] [verify_host] [verify_port] [inspect_url] [inspect_token]
REM Examples:
REM   install-iis-module.bat
REM   install-iis-module.bat strict 127.0.0.1 80
REM   install-iis-module.bat strict 127.0.0.1 80 http://198.51.100.10:19490/internal/inspect MY_SECRET

set HAS_ARGS=0
if not "%~1"=="" set HAS_ARGS=1
set MODE=%~1
if "%MODE%"=="" set MODE=strict
set VERIFY_HOST=%~2
set VERIFY_PORT=%~3
if "%VERIFY_PORT%"=="" set VERIFY_PORT=80
set INSPECT_URL=%~4
set INSPECT_TOKEN=%~5

set APPCMD=%windir%\System32\inetsrv\appcmd.exe
set INSTALL_DIR=C:\Program Files\nemesiis-waf
set LOG_DIR=C:\ProgramData\nemesiis-waf
set SRC_DIR=%~dp0
set LOCK_DIR=%TEMP%\nemesiis-waf-install.lock
set EXIT_CODE=0

if not exist "%APPCMD%" (
    echo [ERROR] IIS appcmd.exe not found at %APPCMD%
    set EXIT_CODE=1
    goto :maybe_pause
)

REM Check Administrator privileges (net session + fsutil fallback when SMB service is disabled)
net session >nul 2>&1
if errorlevel 1 (
    fsutil dirty query %systemdrive% >nul 2>&1
    if errorlevel 1 (
        echo [ERROR] Please run this script from an Administrator Command Prompt ^(or right-click -^> Run as administrator^).
        set EXIT_CODE=1
        goto :maybe_pause
    )
)

REM Locate compiled binaries (supports release ZIP layout and repo scripts\ layout)
set DLL64=%SRC_DIR%bin\nemesiis_waf_x64.dll
if not exist "%DLL64%" set DLL64=%SRC_DIR%..\bin\nemesiis_waf_x64.dll
if not exist "%DLL64%" set DLL64=%SRC_DIR%out\nemesiis_waf_x64.dll
if not exist "%DLL64%" set DLL64=%SRC_DIR%nemesiis_waf_x64.dll

set DLL32=%SRC_DIR%bin\nemesiis_waf_x86.dll
if not exist "%DLL32%" set DLL32=%SRC_DIR%..\bin\nemesiis_waf_x86.dll
if not exist "%DLL32%" set DLL32=%SRC_DIR%out\nemesiis_waf_x86.dll
if not exist "%DLL32%" set DLL32=%SRC_DIR%nemesiis_waf_x86.dll

set VERIFY_EXE=%SRC_DIR%bin\nemesiis_waf_verify.exe
if not exist "%VERIFY_EXE%" set VERIFY_EXE=%SRC_DIR%..\bin\nemesiis_waf_verify.exe
if not exist "%VERIFY_EXE%" set VERIFY_EXE=%SRC_DIR%out\nemesiis_waf_verify.exe
if not exist "%VERIFY_EXE%" set VERIFY_EXE=%SRC_DIR%nemesiis_waf_verify.exe

if not exist "%DLL64%" if not exist "%DLL32%" (
    echo [ERROR] Compiled DLL not found. Build with build.bat or download prebuilt binaries from GitHub Releases.
    set EXIT_CODE=1
    goto :maybe_pause
)

REM Prevent concurrent double-click race on applicationHost.config and DLL swap
mkdir "%LOCK_DIR%" 2>nul
if errorlevel 1 (
    echo [ERROR] Another install-iis-module.bat instance is already running ^(lock: %LOCK_DIR%^).
    echo [HINT]  Wait for it to finish. If a previous run crashed, delete "%LOCK_DIR%" and retry.
    set EXIT_CODE=1
    goto :maybe_pause
)

REM 1. Locale-independent unique timestamp + snapshot IIS applicationHost.config
set TS=
for /f "tokens=2 delims==" %%I in ('wmic os get localdatetime /value 2^>nul ^| findstr "="') do set TS=%%I
if defined TS set TS=%TS:~0,8%-%TS:~8,6%-%RANDOM%
if not defined TS set TS=ts-%RANDOM%-%RANDOM%
set BACKUP_NAME=before-nemesiis-waf-%TS%
"%APPCMD%" add backup "%BACKUP_NAME%" >nul
if errorlevel 1 (
    echo [WARN] appcmd add backup returned non-zero; continuing.
) else (
    echo [OK] Created IIS config backup: %BACKUP_NAME%
)

if not exist "%INSTALL_DIR%" mkdir "%INSTALL_DIR%"
if not exist "%LOG_DIR%" mkdir "%LOG_DIR%"
icacls "%LOG_DIR%" /grant "SYSTEM:(OI)(CI)F" /grant "Administrators:(OI)(CI)F" /grant "IIS_IUSRS:(OI)(CI)M" >nul

REM 2. Write hardened INI config (preserve existing config on no-arg re-run)
set INI_PATH=%INSTALL_DIR%\nemesiis_waf.ini
set PRESERVE_INI=0
if exist "%INI_PATH%" if "%HAS_ARGS%"=="0" set PRESERVE_INI=1
if "%PRESERVE_INI%"=="1" (
    echo [INFO] Existing %INI_PATH% preserved ^(pass explicit mode/args to overwrite^).
) else (
    (
        echo [nemesiis_waf]
        echo enabled=1
        echo nemesiis_mode=%MODE%
        echo inspect_url=%INSPECT_URL%
        echo inspect_token=%INSPECT_TOKEN%
        echo timeout_ms=30
        echo max_body_bytes=262144
        echo circuit_breaker_failures=5
        echo circuit_breaker_cooldown_sec=30
        echo audit_log_path=%LOG_DIR%\audit.jsonl
    ) > "%INI_PATH%"
    if errorlevel 1 (
        echo [ERROR] Failed to write %INI_PATH%
        set EXIT_CODE=1
        goto :cleanup
    )
)
icacls "%INI_PATH%" /inheritance:r /grant:r "SYSTEM:F" /grant:r "Administrators:F" /grant:r "IIS_IUSRS:R" >nul

REM 3. Unregister prior version, clean unlocked .old.* files, swap DLLs, and register x64 + x86
"%APPCMD%" uninstall module "NemesIISWaf64" >nul 2>&1
"%APPCMD%" uninstall module "NemesIISWaf32" >nul 2>&1
del /F /Q "%INSTALL_DIR%\*.old.*" >nul 2>&1

if exist "%DLL64%" (
    if exist "%INSTALL_DIR%\nemesiis_waf_x64.dll" move /Y "%INSTALL_DIR%\nemesiis_waf_x64.dll" "%INSTALL_DIR%\nemesiis_waf_x64.dll.old.%TS%" >nul 2>&1
    copy /Y "%DLL64%" "%INSTALL_DIR%\nemesiis_waf_x64.dll" >nul
    if errorlevel 1 (
        echo [ERROR] Failed to copy nemesiis_waf_x64.dll to %INSTALL_DIR%
        set EXIT_CODE=1
        goto :cleanup
    )
    icacls "%INSTALL_DIR%\nemesiis_waf_x64.dll" /inheritance:r /grant:r "SYSTEM:F" /grant:r "Administrators:F" /grant:r "IIS_IUSRS:RX" >nul
    "%APPCMD%" install module /name:NemesIISWaf64 /image:"%INSTALL_DIR%\nemesiis_waf_x64.dll" /preCondition:bitness64
    if errorlevel 1 (
        set EXIT_CODE=1
        goto :cleanup
    )
    echo [OK] Registered NemesIISWaf64 ^(bitness64^)
)

if exist "%DLL32%" (
    if exist "%INSTALL_DIR%\nemesiis_waf_x86.dll" move /Y "%INSTALL_DIR%\nemesiis_waf_x86.dll" "%INSTALL_DIR%\nemesiis_waf_x86.dll.old.%TS%" >nul 2>&1
    copy /Y "%DLL32%" "%INSTALL_DIR%\nemesiis_waf_x86.dll" >nul
    if errorlevel 1 (
        echo [ERROR] Failed to copy nemesiis_waf_x86.dll to %INSTALL_DIR%
        set EXIT_CODE=1
        goto :cleanup
    )
    icacls "%INSTALL_DIR%\nemesiis_waf_x86.dll" /inheritance:r /grant:r "SYSTEM:F" /grant:r "Administrators:F" /grant:r "IIS_IUSRS:RX" >nul
    "%APPCMD%" install module /name:NemesIISWaf32 /image:"%INSTALL_DIR%\nemesiis_waf_x86.dll" /preCondition:bitness32
    if errorlevel 1 (
        set EXIT_CODE=1
        goto :cleanup
    )
    echo [OK] Registered NemesIISWaf32 ^(bitness32^)
)

if not exist "%INSTALL_DIR%\initial_backup.txt" echo %BACKUP_NAME%> "%INSTALL_DIR%\initial_backup.txt"
echo %BACKUP_NAME%> "%INSTALL_DIR%\last_backup.txt"
echo [OK] Active IIS modules:
"%APPCMD%" list module | findstr /I "NemesIISWaf"
echo [OK] Installed. Emergency 5s bypass: set enabled=0 in %INI_PATH%

REM 4. Run zero-dependency C++ raw-TCP acceptance verifier if verify_host was given
if not "%VERIFY_HOST%"=="" (
    if exist "%VERIFY_EXE%" (
        echo [VERIFY] Running nemesiis_waf_verify.exe against %VERIFY_HOST%:%VERIFY_PORT% ...
        "%VERIFY_EXE%" --host "%VERIFY_HOST%" --port "%VERIFY_PORT%" --mode "%MODE%" --audit-log "%LOG_DIR%\audit.jsonl"
        set EXIT_CODE=!errorlevel!
    ) else (
        echo [WARN] nemesiis_waf_verify.exe not found; skipping automated verification.
    )
)

:cleanup
rmdir "%LOCK_DIR%" >nul 2>&1

:maybe_pause
REM Pause only when double-clicked from Explorer (cmd /c), never when run from an interactive shell/CI
echo %cmdcmdline% | find /i "/c" >nul
if not errorlevel 1 pause
endlocal & exit /b %EXIT_CODE%
