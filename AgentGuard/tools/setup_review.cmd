@echo off
setlocal
cd /d "%~dp0.." || exit /b 1
echo AgentGuard - install Python dependencies
echo This downloads packages. It does not run models or start Docker.
if not exist ".tmp\install-temp" mkdir ".tmp\install-temp"
if errorlevel 1 goto failed
if not exist ".tmp\pip-cache" mkdir ".tmp\pip-cache"
if errorlevel 1 goto failed
set "TEMP=%CD%\.tmp\install-temp"
set "TMP=%TEMP%"
set "PIP_CACHE_DIR=%CD%\.tmp\pip-cache"
set "CHECK_PYTHON=import struct, sys; sys.exit(0 if sys.version_info[:2] == (3, 11) and struct.calcsize('P') == 8 else 1)"
if exist ".venv\Scripts\python.exe" goto check_venv
py -3.11 -I -S -c "%CHECK_PYTHON%" >nul 2>&1
if not errorlevel 1 goto launcher
python -I -S -c "%CHECK_PYTHON%" >nul 2>&1
if errorlevel 1 goto missing_python
python -I -m venv .venv
if errorlevel 1 goto failed
goto check_venv
:launcher
py -3.11 -I -m venv .venv
if errorlevel 1 goto failed
:check_venv
".venv\Scripts\python.exe" -I -S -c "%CHECK_PYTHON%"
if errorlevel 1 goto wrong_venv
".venv\Scripts\python.exe" -m pip install --require-hashes -r requirements-agent-full.lock.txt
if errorlevel 1 goto failed
".venv\Scripts\python.exe" -m pip check
if errorlevel 1 goto failed
echo Ready. Double-click the launcher in the project root to open AgentGuard.
pause
exit /b 0
:missing_python
echo Python 3.11 x64 is required. Install it with Python Launcher or add it to PATH.
echo Reopen the terminal and check py -3.11 --version or python --version.
pause
exit /b 1
:wrong_venv
echo The current .venv cannot run Python 3.11 x64. No packages were installed.
echo Move the old .venv aside and rerun this installer in the original project folder.
pause
exit /b 1
:failed
echo Installation failed. Check Python 3.11 and your network connection.
echo See docs\current\DEPLOYMENT_GUIDE.html for instructions.
pause
exit /b 1
