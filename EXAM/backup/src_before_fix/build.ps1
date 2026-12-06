$ErrorActionPreference = "Continue"

$mingwBin = "E:\Clion\CLion 2026.1.3\bin\mingw\bin"
$env:PATH = "$mingwBin;" + $env:PATH
$gpp = Join-Path $mingwBin "g++.exe"
$windres = Join-Path $mingwBin "windres.exe"
$resObj = "E:\1\EXAM\src\app_res.o"
$out = "E:\1\EXAM\ExamClient.exe"
$outDev = "E:\1\EXAM\ExamClient_Dev.exe"

if (Test-Path "E:\1\EXAM\main.o") { Remove-Item "E:\1\EXAM\main.o" -Force }
if (Test-Path $resObj) { Remove-Item $resObj -Force }

& $windres --input-format=rc --include-dir="E:\1\EXAM\src" "E:\1\EXAM\src\app.rc" -O coff -o $resObj
if ($LASTEXITCODE -ne 0) {
    Write-Error "windres failed with $LASTEXITCODE"
    exit $LASTEXITCODE
}

$sources = @(
    "E:\1\EXAM\src\main.cpp",
    "E:\1\EXAM\src\guard_core.cpp",
    "E:\1\EXAM\src\env_guard.cpp",
    "E:\1\EXAM\src\net_lock.cpp",
    "E:\1\EXAM\src\stealth_api.cpp",
    "E:\1\EXAM\src\anti_re.cpp",
    "E:\1\EXAM\src\exam_ui.cpp",
    "E:\1\EXAM\src\ui_dialog.cpp",
    $resObj
)

$flags = @(
    "-std=c++17",
    "-O2",
    "-Wall",
    "-Wextra",
    "-DNDEBUG",
    "-fno-rtti",
    "-fno-ident",
    "-fvisibility=hidden",
    "-municode",
    "-mwindows",
    "-static",
    "-static-libgcc",
    "-static-libstdc++",
    "-s",
    "-Wl,--nxcompat",
    "-Wl,--dynamicbase",
    "-Wl,--high-entropy-va"
)

# 仅保留常规桌面渲染所需的导入库；所有安全/硬件/网络/监控 API 均由 stealth_api 运行期按哈希解析
$libs = @(
    "-ld2d1",
    "-ldwrite",
    "-lole32",
    "-luuid",
    "-lgdi32",
    "-luser32"
)

& $gpp @flags @sources -o $out @libs
$rc1 = $LASTEXITCODE

$devFlags = $flags + @("-DEXAM_DEV_BUILD=1")
& $gpp @devFlags @sources -o $outDev @libs
$rc2 = $LASTEXITCODE

if (Test-Path $resObj) { Remove-Item $resObj -Force }
if ($rc1 -ne 0) { exit $rc1 }
if ($rc2 -ne 0) { exit $rc2 }

Get-Item $out, $outDev | Select-Object Name, Length, LastWriteTime
