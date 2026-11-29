$ErrorActionPreference = "Stop"

$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
if (-not (Test-Path $vswhere)) { Write-Error "vswhere.exe not found." }
$vs = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (-not $vs) { Write-Error "No VS install with MSVC x64 tools found." }
$vcvars = Join-Path $vs "VC\Auxiliary\Build\vcvars64.bat"
Write-Host "[build] MSVC at: $vs"

$envDump = cmd /c "`"$vcvars`" >nul && set"
foreach ($line in $envDump) {
    if ($line -match "^(.*?)=(.*)$") {
        Set-Item -Force -Path "env:\$($Matches[1])" -Value $Matches[2]
    }
}

$root  = $PSScriptRoot
$src   = Join-Path $root "src"
$tools = Join-Path $root "tools"
$out   = Join-Path $root "build"
New-Item -ItemType Directory -Force -Path $out | Out-Null

$cflags = @("/nologo","/std:c++17","/EHsc","/O2","/MT","/W3","/D_WIN32_WINNT=0x0A00","/DWIN32_LEAN_AND_MEAN","/DUNICODE","/D_UNICODE","/I$src")
$libs_dll = @("winhttp.lib","psapi.lib","kernel32.lib","user32.lib","advapi32.lib")
$libs_exe = @("shlwapi.lib","psapi.lib","kernel32.lib","user32.lib","advapi32.lib")

Push-Location $out

Write-Host "[build] strip.dll"
$args_strip = $cflags + @("$src\strip.cpp","/LD","/Fe:strip.dll","/link","/MACHINE:X64","/DEF:$src\strip.def") + $libs_dll
& cl.exe @args_strip
if ($LASTEXITCODE -ne 0) { Pop-Location; throw "strip.dll build failed" }

Write-Host "[build] emu.exe"
$args_emu = $cflags + @("$src\emu_main.cpp","/Fe:emu.exe","/link","/MACHINE:X64","/SUBSYSTEM:CONSOLE") + $libs_exe
& cl.exe @args_emu
if ($LASTEXITCODE -ne 0) { Pop-Location; throw "emu.exe build failed" }

Write-Host "[build] find_endpoints.dll"
$args_find = $cflags + @("$tools\find_endpoints.cpp","/LD","/Fe:find_endpoints.dll","/link","/MACHINE:X64") + $libs_dll
& cl.exe @args_find
if ($LASTEXITCODE -ne 0) { Pop-Location; throw "find_endpoints.dll build failed" }

Pop-Location
Write-Host ""
Write-Host "[build] OK - artifacts in $out"
Get-ChildItem -Path $out -Include "emu.exe","strip.dll","find_endpoints.dll" -File | Format-Table Name,Length
