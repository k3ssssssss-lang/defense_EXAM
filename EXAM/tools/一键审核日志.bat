@echo off
chcp 65001 >nul
setlocal
set "TARGET=%~1"
if "%TARGET%"=="" set "TARGET=%~dp0..\session_events.log"
python "%~dp0audit_logs.py" "%TARGET%" --out-dir "%~dp0..\audit_output" --open
if errorlevel 1 (
    echo.
    echo 审核失败，请确认已安装 Python 3 且目标路径存在有效日志。
    pause
)
