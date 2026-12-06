$ErrorActionPreference = "Continue"

$mingwBin = "E:\Clion\CLion 2026.1.3\bin\mingw\bin"
if (-not (Test-Path "$mingwBin\g++.exe")) {
    Write-Error "MinGW g++ not found at $mingwBin"
    exit 1
}
$env:PATH = "$mingwBin;$env:PATH"

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$rootDir = Split-Path -Parent (Split-Path -Parent $scriptDir)
$objDir = Join-Path $scriptDir "obj"
if (-not (Test-Path $objDir)) {
    New-Item -ItemType Directory -Path $objDir | Out-Null
}

$outExe = Join-Path $rootDir "LogAuditor.exe"
$resObj = Join-Path $objDir "auditor_res.o"
$scorerObj = Join-Path $objDir "log_scorer.o"
$mainObj = Join-Path $objDir "main.o"

Write-Host "Compiling resources..."
& "$mingwBin\windres.exe" (Join-Path $scriptDir "auditor.rc") -O coff -o $resObj
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$cxxFlags = @(
    "-std=c++17", "-O2", "-Wall", "-Wextra", "-DNDEBUG",
    "-fno-rtti", "-fno-ident", "-fvisibility=hidden",
    "-DUNICODE", "-D_UNICODE"
)

Write-Host "Compiling log_scorer.cpp..."
& "$mingwBin\g++.exe" @cxxFlags -c (Join-Path $scriptDir "log_scorer.cpp") -o $scorerObj
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "Compiling main.cpp..."
& "$mingwBin\g++.exe" @cxxFlags -c (Join-Path $scriptDir "main.cpp") -o $mainObj
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "Linking $outExe..."
$linkFlags = @(
    "-municode", "-mwindows", "-static", "-static-libgcc", "-static-libstdc++", "-s",
    "-Wl,--nxcompat", "-Wl,--dynamicbase", "-Wl,--high-entropy-va"
)
$libs = @("-ld2d1", "-ldwrite", "-lole32", "-luuid", "-lshell32", "-lcomdlg32", "-lgdi32", "-luser32")

& "$mingwBin\g++.exe" @linkFlags $mainObj $scorerObj $resObj -o $outExe @libs
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$fi = Get-Item $outExe
Write-Host ("Built successfully: {0} ({1:N0} bytes)" -f $fi.FullName, $fi.Length)
