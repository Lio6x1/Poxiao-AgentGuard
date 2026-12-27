@echo off
setlocal EnableExtensions DisableDelayedExpansion
set "LAUNCHER=%~dp0AgentGuard-Benchmarks\pi_examples\launcher.py"
set "PY=%~dp0AgentGuard\.venv\Scripts\python.exe"
set "SELECTOR="
if exist "%PY%" goto existing
for %%P in (python.exe) do set "PY=%%~$PATH:P"
if not defined PY goto pylauncher
if /i "%PY%"=="%LOCALAPPDATA%\Microsoft\WindowsApps\python.exe" goto pylauncher
"%PY%" -I -B -c "import sys; sys.exit(sys.version_info[:2] != (3,11) or sys.maxsize < 2**32)" >nul 2>&1
if not errorlevel 1 goto launch

:pylauncher
for %%P in (py.exe) do set "PY=%%~$PATH:P"
if not defined PY goto missing
"%PY%" -0p 2>nul | "%SystemRoot%\System32\findstr.exe" /L "3.11" >nul
if errorlevel 1 goto missing
set "SELECTOR=-3.11-64"
goto launch

:existing
"%PY%" -I -B -c "import sys; sys.exit(sys.version_info[:2] != (3,11) or sys.maxsize < 2**32)" >nul 2>&1
if not errorlevel 1 goto launch
echo Cannot start AgentGuard\.venv with Python 3.11 x64. Repair the existing environment first.
goto failed

:missing
echo Install Python 3.11 x64 for Windows, add it to PATH, and reopen this launcher.
:failed
if "%~1"=="" pause
exit /b 1

:launch
"%PY%" %SELECTOR% -I -B -X utf8 "%LAUNCHER%" %*
exit /b %ERRORLEVEL%
