@echo off
setlocal enabledelayedexpansion

REM Zero-PowerShell uninstaller / rollback for nemesiis-waf Native IIS Global Module.
REM Works identically on Windows Server 2008 / 2008 R2 / 2012 / 2012 R2 / 2016 / 2019 / 2022.
REM
REM Usage:
REM   uninstall-iis-module.bat                      (unregister modules; IIS drains old workers gracefully)
REM   uninstall-iis-module.bat --recycle            (also trigger overlapped recycle of all started AppPools)
REM   uninstall-iis-module.bat --purge              (recycle AppPools and delete C:\Program Files\nemesiis-waf)
REM   uninstall-iis-module.bat --restore <backup>   (restore full IIS applicationHost.config snapshot)

set APPCMD=%windir%\System32\inetsrv\appcmd.exe
set INSTALL_DIR=C:\Program Files\nemesiis-waf
set INI_PATH=%INSTALL_DIR%\nemesiis_waf.ini

set DO_RECYCLE=0
set DO_PURGE=0
set RESTORE_NAME=

:parse_args
if "%~1"=="" goto args_done
if /I "%~1"=="--recycle" set DO_RECYCLE=1
if /I "%~1"=="--purge" (
    set DO_RECYCLE=1
    set DO_PURGE=1
)
if /I "%~1"=="--restore" (
    set RESTORE_NAME=%~2
    shift
)
shift
goto parse_args
:args_done

net session >nul 2>&1
if errorlevel 1 (
    fsutil dirty query %systemdrive% >nul 2>&1
    if errorlevel 1 (
        echo [ERROR] Please run this script from an Administrator Command Prompt.
        exit /b 1
    )
)

if not exist "%APPCMD%" (
    echo [ERROR] IIS appcmd.exe not found at %APPCMD%
    exit /b 1
)

REM Step 1: Immediately flip enabled=0 so any draining w3wp.exe fails open within 5s
if exist "%INI_PATH%" (
    (
        echo [nemesiis_waf]
        echo enabled=0
        echo nemesiis_mode=off
    ) > "%INI_PATH%"
    echo [OK] Disabled module via %INI_PATH% ^(enabled=0^)
)

REM Step 2: Restore IIS config backup OR cleanly unregister both global modules
if not "%RESTORE_NAME%"=="" (
    "%APPCMD%" restore backup "%RESTORE_NAME%"
    if errorlevel 1 exit /b 1
    echo [OK] Restored IIS configuration backup: %RESTORE_NAME%
) else (
    "%APPCMD%" uninstall module "NemesIISWaf64" >nul 2>&1
    "%APPCMD%" uninstall module "NemesIISWaf32" >nul 2>&1
    echo [OK] Unregistered NemesIISWaf64 and NemesIISWaf32 from IIS.
)

REM Step 3: Optionally trigger overlapped AppPool recycle so w3wp.exe releases DLL handles
if "%DO_RECYCLE%"=="1" (
    for /f "usebackq tokens=*" %%p in (`"%APPCMD%" list apppool /state:Started /text:name 2^>nul`) do (
        "%APPCMD%" recycle apppool /apppool.name:"%%p" >nul 2>&1
        echo [OK] Recycled AppPool: %%p
    )
    ping 127.0.0.1 -n 4 >nul
)

REM Step 4: Verify removal
"%APPCMD%" list module 2>nul | findstr /I "NemesIISWaf" >nul
if errorlevel 1 (
    echo [PASS] Verified NemesIISWaf64 / NemesIISWaf32 removed from IIS.
) else (
    echo [WARN] NemesIISWaf still listed in appcmd list module!
)

REM Step 5: Optionally purge install directory
if "%DO_PURGE%"=="1" if exist "%INSTALL_DIR%" (
    rmdir /S /Q "%INSTALL_DIR%" 2>nul
    if exist "%INSTALL_DIR%" (
        echo [WARN] Some DLLs still locked by draining w3wp.exe; delete %INSTALL_DIR% after workers exit.
    ) else (
        echo [OK] Removed %INSTALL_DIR%
    )
)

endlocal
exit /b 0
