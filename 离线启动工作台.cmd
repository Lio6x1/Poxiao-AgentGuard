@echo off
setlocal EnableExtensions DisableDelayedExpansion
rem This shortcut only opens the offline workbench. Never forward live flags.
cd /d "%~dp0AgentGuard" || exit /b 1
set "AGENTGUARD_REGRESSION_NO_PAID_API=1"
if not defined POXIAO_PYTHON set "POXIAO_PYTHON=%CD%\.venv\Scripts\python.exe"
if not exist "%POXIAO_PYTHON%" goto setup
rem Pi can create a bare .venv without the workbench dependencies.
"%POXIAO_PYTHON%" -I -B -c "import importlib.util as u,sys; sys.exit(not all(u.find_spec(n) for n in ('langchain_core','langgraph','deepagents')))" >nul 2>&1
if errorlevel 1 goto setup
if /i "%~1"=="--no-browser" goto headless
call tools\start_review.cmd --offline
exit /b %errorlevel%
:headless
call tools\start_review.cmd --offline --no-browser
exit /b %errorlevel%

:setup
set "SAVED_CP="
for /f "tokens=2 delims=:" %%C in ('chcp') do set "SAVED_CP=%%C"
if defined SAVED_CP chcp 936 >nul
echo.
echo [破晓智盾] 尚未找到工作台所需的 Python 环境或依赖。
echo 安装 Python 3.11（64 位）后，双击 AgentGuard\tools\setup_review.cmd。
echo 看到 Ready 后按任意键，再次双击“离线启动工作台.cmd”。
echo 已有 Pi 示例环境也需安装工作台依赖。首次安装通常需要联网。
echo 如已设置 POXIAO_PYTHON，请确认它指向安装了工作台依赖的解释器。
echo 详细步骤和离线安装方法见 AgentGuard\使用指南.html。
echo.
if defined SAVED_CP chcp %SAVED_CP% >nul
pause
exit /b 1
