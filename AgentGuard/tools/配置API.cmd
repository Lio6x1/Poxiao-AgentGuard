@echo off
setlocal
cd /d "%~dp0.." || exit /b 1
if not exist ".venv\Scripts\python.exe" (
  echo Run tools\setup_review.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -B -X utf8 -m scripts.configure_api
set "configure_exit=%errorlevel%"
pause
exit /b %configure_exit%
