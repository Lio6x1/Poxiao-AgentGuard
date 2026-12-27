@echo off
setlocal
cd /d "%~dp0.." || exit /b 1
if not exist ".venv\Scripts\python.exe" (
  echo Run tools\setup_review.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -B -X utf8 -m scripts.prepare_components %*
set "result=%ERRORLEVEL%"
if not "%result%"=="0" echo See docs\current\DEPLOYMENT_GUIDE.html and the preparation receipt.
pause
exit /b %result%
