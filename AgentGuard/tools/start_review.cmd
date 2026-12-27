@echo off
setlocal
cd /d "%~dp0.." || exit /b 1
if not defined POXIAO_PYTHON set "POXIAO_PYTHON=%CD%\.venv\Scripts\python.exe"
rem This batch is GBK. Restore the caller's code page before Python runs or CMD waits.
set "SAVED_CP="
for /f "tokens=2 delims=:" %%C in ('chcp') do set "SAVED_CP=%%C"
if defined SAVED_CP chcp 936 >nul
if exist "%POXIAO_PYTHON%" goto ready
echo.
echo [破晓智盾] 未找到可用的 Python 虚拟环境，网页工作台无法启动。
echo.
echo 请按下面任一方式处理后重试：
echo   1. 安装 Python 3.11（64 位），双击 tools\setup_review.cmd 准备依赖（首次通常需要联网）。
echo   2. 已有依赖齐全的 Python 3.11（64 位）环境时，将 POXIAO_PYTHON 设为其 python.exe 的完整路径。
echo   如已设置无效的 POXIAO_PYTHON，请先清除该变量，再使用工程的 .venv。
echo.
echo 详细说明见 docs\current\环境配置指南.md
echo.
if defined SAVED_CP chcp %SAVED_CP% >nul
pause
exit /b 1
:ready
echo.
echo 破晓智盾 · 正在启动本机工作台，请保持此窗口打开。
echo 启动后会自动打开浏览器；若未打开，请复制下方地址访问。
echo 按 Ctrl+C 可安全退出。
echo.
if defined SAVED_CP chcp %SAVED_CP% >nul
set "PYTHONIOENCODING=utf-8:replace"
"%POXIAO_PYTHON%" -B -X utf8 judge_ui\offline.py %*
set "result=%ERRORLEVEL%"
if "%result%"=="0" exit /b 0
if defined SAVED_CP chcp 936 >nul
echo.
echo [破晓智盾] 启动未完成，请查看上方错误信息。
echo 常见原因：端口被占用、依赖缺失、归档文件被移动。
echo 排查指引见 docs\current\环境配置指南.md
if defined SAVED_CP chcp %SAVED_CP% >nul
pause
exit /b %result%
