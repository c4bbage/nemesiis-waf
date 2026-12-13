@echo off
setlocal enabledelayedexpansion

REM Official MSVC build script for nemesiis-waf Native IIS Global Module (x64 + x86)
REM Produces statically linked (/MT) DLLs targeting _WIN32_WINNT=0x0600 with zero VC++ CRT dependency.
REM Compatible with Windows Server 2008 R2 / 2012 / 2012 R2 / 2016 / 2019 / 2022
REM (and Server 2008 SP2 when built with VS 2017 v141 toolset).

set VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe
if not exist "%VSWHERE%" (
    echo [ERROR] Visual Studio Installer vswhere.exe not found. Install Visual Studio Build Tools with C++ workload and Windows SDK.
    exit /b 1
)

REM Prefer VS 2017 (v141) when present for maximum Windows Server 2008 SP2 compatibility
set VSDIR=
for /f "usebackq tokens=*" %%i in (`"%VSWHERE%" -version "[15.0,16.0)" -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set VSDIR=%%i
if not "%VSDIR%"=="" (
    echo [INFO] Using Visual Studio 2017 ^(v141^) for Windows Server 2008 SP2+ compatibility: %VSDIR%
) else (
    for /f "usebackq tokens=*" %%i in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set VSDIR=%%i
    if not "%VSDIR%"=="" (
        echo [INFO] Using latest Visual Studio: %VSDIR%
    )
)

if "%VSDIR%"=="" (
    echo [ERROR] Visual Studio C++ x86/x64 build tools not found.
    exit /b 1
)

set VCVARS64=%VSDIR%\VC\Auxiliary\Build\vcvars64.bat
set VCVARS32=%VSDIR%\VC\Auxiliary\Build\vcvars32.bat

if not exist bin mkdir bin

echo [1/4] Running 79-case C++ NemesIIS detector unit tests ...
setlocal
call "%VCVARS64%" >nul
cl.exe /nologo /utf-8 /std:c++17 /O2 /W4 /WX /EHsc /MT /Isrc tests\test_nemesiis.cpp /Fe:bin\test_nemesiis.exe
if errorlevel 1 (
    endlocal
    exit /b 1
)
bin\test_nemesiis.exe
if errorlevel 1 (
    endlocal
    exit /b 1
)
del /q test_nemesiis.obj bin\test_nemesiis.exe 2>nul

echo [2/4] Building bin\nemesiis_waf_x64.dll (IIS 64-bit AppPools^) ...
cl.exe /nologo /utf-8 /std:c++17 /O2 /W4 /WX /EHsc /MT /LD /D_WIN32_WINNT=0x0600 /Isrc src\nemesiis_waf.cpp ^
    /Fe:bin\nemesiis_waf_x64.dll /link /DEF:src\nemesiis_waf.def winhttp.lib ws2_32.lib /SUBSYSTEM:WINDOWS,6.00
if errorlevel 1 (
    endlocal
    exit /b 1
)
del /q nemesiis_waf.obj bin\nemesiis_waf_x64.exp bin\nemesiis_waf_x64.lib 2>nul
endlocal

echo [3/4] Building bin\nemesiis_waf_x86.dll (IIS 32-bit AppPools^) ...
setlocal
call "%VCVARS32%" >nul
cl.exe /nologo /utf-8 /std:c++17 /O2 /W4 /WX /EHsc /MT /LD /D_WIN32_WINNT=0x0600 /Isrc src\nemesiis_waf.cpp ^
    /Fe:bin\nemesiis_waf_x86.dll /link /DEF:src\nemesiis_waf.def winhttp.lib ws2_32.lib /SUBSYSTEM:WINDOWS,6.00
if errorlevel 1 (
    endlocal
    exit /b 1
)
del /q nemesiis_waf.obj bin\nemesiis_waf_x86.exp bin\nemesiis_waf_x86.lib 2>nul

echo [4/4] Building bin\nemesiis_waf_verify.exe (zero-dependency Win32 raw-TCP verifier^) ...
cl.exe /nologo /utf-8 /std:c++17 /O2 /W4 /WX /EHsc /MT /D_WIN32_WINNT=0x0600 src\nemesiis_waf_verify.cpp ^
    /Fe:bin\nemesiis_waf_verify.exe /link ws2_32.lib /SUBSYSTEM:CONSOLE,6.00
if errorlevel 1 (
    endlocal
    exit /b 1
)
del /q nemesiis_waf_verify.obj 2>nul
endlocal

echo [OK] Build complete:
dir /b bin\nemesiis_waf_*.dll bin\nemesiis_waf_verify.exe
exit /b 0
