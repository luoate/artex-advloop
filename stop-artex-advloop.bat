@echo off
chcp 65001 >nul
setlocal EnableExtensions
title 停止 ARTEX 对抗迭代环境
for %%I in ("%~dp0.") do set "PROJECT_ROOT=%%~fI"
set "WSL_DISTRO=%ARTEX_WSL_DISTRO%"
if "%WSL_DISTRO%"=="" set "WSL_DISTRO=DockerEngine"

powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%PROJECT_ROOT%\scripts\stop-all.ps1" -ProjectRoot "%PROJECT_ROOT%" -WslDistro "%WSL_DISTRO%" -Quiet
set "STOP_RESULT=%ERRORLEVEL%"
if not "%STOP_RESULT%"=="0" (
  echo 部分服务未停止，退出码 %STOP_RESULT%；请查看 logs\shutdown.log。
  timeout /t 60
) else (
  echo 所有项目服务已停止。
  timeout /t 3 >nul
)
endlocal & exit /b %STOP_RESULT%
