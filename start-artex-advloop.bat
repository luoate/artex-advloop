@echo off
chcp 65001 >nul
setlocal EnableExtensions
title ARTEX 对抗迭代环境
for %%I in ("%~dp0.") do set "PROJECT_ROOT=%%~fI"
set "WSL_DISTRO=%ARTEX_WSL_DISTRO%"
if "%WSL_DISTRO%"=="" set "WSL_DISTRO=DockerEngine"

echo 正在启动 ARTEX 对抗迭代环境，请稍候...
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%PROJECT_ROOT%\scripts\start-all.ps1" -ProjectRoot "%PROJECT_ROOT%" -WslDistro "%WSL_DISTRO%"
set "START_RESULT=%ERRORLEVEL%"
if not "%START_RESULT%"=="0" (
  echo.
  echo 启动失败，退出码 %START_RESULT%。请查看 logs\startup.log。
  echo 窗口将在 60 秒后关闭。
  timeout /t 60
  endlocal & exit /b %START_RESULT%
)

echo.
echo 所有服务已启动。直接关闭此窗口不会自动停止后台服务。
echo 输入 STOP 并按回车，停止控制台、模型、网关、靶场和 ARTEX。

:wait_for_stop
powershell.exe -NoLogo -NoProfile -Command "$stopText = Read-Host 'Type STOP and press Enter to stop all services'; if ($stopText.Trim() -ine 'STOP') { exit 1 }"
if errorlevel 1 (
  echo 未输入 STOP，服务继续运行。
  goto wait_for_stop
)

powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%PROJECT_ROOT%\scripts\stop-all.ps1" -ProjectRoot "%PROJECT_ROOT%" -WslDistro "DockerEngine" -Quiet
set "STOP_RESULT=%ERRORLEVEL%"
if not "%STOP_RESULT%"=="0" (
  echo.
  echo 停止流程未能完整完成，请查看 logs\shutdown.log。
  timeout /t 60
) else (
  echo.
  echo 所有项目服务已停止。
  timeout /t 3 >nul
)
endlocal & exit /b %STOP_RESULT%
