@echo off
chcp 65001 >nul
setlocal EnableExtensions
title ARTEX 对抗迭代环境 - 一键部署
for %%I in ("%~dp0.") do set "PROJECT_ROOT=%%~fI"

echo 正在部署 ARTEX 对抗迭代环境，请稍候...
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%PROJECT_ROOT%\scripts\deploy.ps1" -ProjectRoot "%PROJECT_ROOT%"
set "DEPLOY_RESULT=%ERRORLEVEL%"
if not "%DEPLOY_RESULT%"=="0" (
  echo.
  echo 部署失败，退出码 %DEPLOY_RESULT%。请查看 logs\deploy.log。
  timeout /t 30
) else (
  echo.
  echo 部署完成。控制台：http://127.0.0.1:8090
  timeout /t 3 >nul
)
endlocal & exit /b %DEPLOY_RESULT%
