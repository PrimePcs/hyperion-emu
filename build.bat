@echo off
setlocal enableextensions

set ROOT=%~dp0
set SRC=%ROOT%src
set TOOLS=%ROOT%tools
set OUT=%ROOT%build

if not exist "%OUT%" mkdir "%OUT%"

for /f "usebackq delims=" %%i in (`"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set VSPATH=%%i
if "%VSPATH%"=="" (
    echo [build] no MSVC found
    exit /b 1
)
echo [build] MSVC at: %VSPATH%

call "%VSPATH%\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 (
    echo [build] vcvars64 failed
    exit /b 1
)

set CFLAGS=/nologo /std:c++17 /EHsc /O2 /MT /W3 /D_WIN32_WINNT=0x0A00 /DWIN32_LEAN_AND_MEAN /DUNICODE /D_UNICODE /I"%SRC%"
set LIBS_DLL=winhttp.lib psapi.lib kernel32.lib user32.lib advapi32.lib
set LIBS_EXE=shlwapi.lib psapi.lib kernel32.lib user32.lib advapi32.lib

pushd "%OUT%"

echo [build] strip.dll
cl.exe %CFLAGS% "%SRC%\strip.cpp" /LD /Fe:strip.dll /link /MACHINE:X64 /DEF:"%SRC%\strip.def" %LIBS_DLL%
if errorlevel 1 ( popd & echo [build] strip.dll failed & exit /b 1 )

echo [build] emu.exe
cl.exe %CFLAGS% "%SRC%\emu_main.cpp" /Fe:emu.exe /link /MACHINE:X64 /SUBSYSTEM:CONSOLE %LIBS_EXE%
if errorlevel 1 ( popd & echo [build] emu.exe failed & exit /b 1 )

echo [build] find_endpoints.dll
cl.exe %CFLAGS% "%TOOLS%\find_endpoints.cpp" /LD /Fe:find_endpoints.dll /link /MACHINE:X64 %LIBS_DLL%
if errorlevel 1 ( popd & echo [build] find_endpoints.dll failed & exit /b 1 )

popd
echo [build] OK - artifacts in %OUT%
dir /b "%OUT%\emu.exe" "%OUT%\strip.dll" "%OUT%\find_endpoints.dll"
exit /b 0
