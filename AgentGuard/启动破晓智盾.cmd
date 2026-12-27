@echo off
setlocal
rem 默认按实时模式启动：防护对比的「实时对话」会真实调用本机已配置的模型。
rem 需要纯离线（不产生任何模型请求）时，显式加 --offline。
set "MODE=--chat --live-exec"
if "%AGENTGUARD_REGRESSION_NO_PAID_API%"=="1" set "MODE=--offline"
if "%~1"=="--offline" set "MODE="
call "%~dp0tools\start_review.cmd" %MODE% %*
exit /b %ERRORLEVEL%
