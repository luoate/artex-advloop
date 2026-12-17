@echo off
chcp 65001 >nul
REM ============================================================================
REM ARTEX AdvLoop 启动入口（Windows 批处理）
REM ----------------------------------------------------------------------------
REM 用途与流程：
REM   1) 切换控制台代码页为 UTF-8（65001），确保中文输出正常显示；
REM   2) 将 PROJECT_ROOT 设为批处理所在目录的绝对路径（脚本目录的父级规范路径）；
REM   3) 选择 WSL 发行版：优先环境变量 ADVLOOP_WSL_DISTRO（可写入 .env），未设置时默认 DockerEngine，
REM      Docker 运行在该 WSL 发行版内，而不是 Windows Docker Desktop；
REM   4) 调用 scripts\start-all.ps1 以绕过执行策略的方式启动标题、模型服务、检测网关、
REM      控制台以及 ARTEX，并记录返回的 ERRORLEVEL；
REM   5) 启动失败时显示 logs\startup.log 提示并停留 60 秒后退出；
REM   6) 启动成功后进入等待循环：关闭窗口不会自动停止后台服务，只有输入 STOP 并回车，
REM      才会调用 scripts\stop-all.ps1 -Quiet 停止控制台、模型、网关、靶场和 ARTEX。
REM
REM 副作用：
REM   启动后台常驻服务、写入 logs\startup.log 与 logs\shutdown.log、打开浏览器控制台；
REM   退出码沿用 start-all.ps1 或 stop-all.ps1 的结果。
REM ============================================================================
setlocal EnableExtensions
title ARTEX 对抗迭代环境
REM 计算项目根目录绝对路径，兼容从任意目录双击或快捷方式启动。
for %%I in ("%~dp0.") do set "PROJECT_ROOT=%%~fI"
REM WSL 发行版选择：环境变量 ADVLOOP_WSL_DISTRO 覆盖，默认 DockerEngine。
set "WSL_DISTRO=%ADVLOOP_WSL_DISTRO%"
if "%WSL_DISTRO%"=="" set "WSL_DISTRO=DockerEngine"

echo 正在启动 ARTEX 对抗迭代环境，请稍候...
REM 调用 PowerShell 启动脚本；-ExecutionPolicy Bypass 仅对本次进程生效，避免修改系统策略。
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%PROJECT_ROOT%\scripts\start-all.ps1" -ProjectRoot "%PROJECT_ROOT%" -WslDistro "%WSL_DISTRO%"
set "START_RESULT=%ERRORLEVEL%"
REM 启动失败：提示查看 logs\startup.log，等待 60 秒让用户看到错误，然后以原退出码退出。
if not "%START_RESULT%"=="0" (
  echo.
  echo 启动失败，退出码 %START_RESULT%。请查看 logs\startup.log。
  echo 窗口将在 60 秒后关闭。
  timeout /t 60
  endlocal & exit /b %START_RESULT%
)

REM 启动成功：提醒用户直接关窗不会停止后台服务，必须输入 STOP。
echo.
echo 所有服务已启动。直接关闭此窗口不会自动停止后台服务。
echo 输入 STOP 并按回车，停止控制台、模型、网关、靶场和 ARTEX。

:wait_for_stop
REM 通过 PowerShell Read-Host 读取用户输入；只有忽略大小写后严格等于 STOP 才返回 0，否则返回 1 继续循环。
powershell.exe -NoLogo -NoProfile -Command "$stopText = Read-Host 'Type STOP and press Enter to stop all services'; if ($stopText.Trim() -ine 'STOP') { exit 1 }"
if errorlevel 1 (
  echo 未输入 STOP，服务继续运行。
  goto wait_for_stop
)

REM 用户确认停止：调用 stop-all.ps1 -Quiet 清理全部服务并记录退出码。
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%PROJECT_ROOT%\scripts\stop-all.ps1" -ProjectRoot "%PROJECT_ROOT%" -WslDistro "%WSL_DISTRO%" -Quiet
set "STOP_RESULT=%ERRORLEVEL%"
REM 停止流程有失败时提示查看 logs\shutdown.log 并停留；成功则短暂延时后自动关闭。
if not "%STOP_RESULT%"=="0" (
  echo.
  echo 停止流程未能完整完成，请查看 logs\shutdown.log。
  timeout /t 60
) else (
  echo.
  echo 所有项目服务已停止。
  timeout /t 3 >nul
)
REM 结束本地环境并以停止流程的退出码退出。
endlocal & exit /b %STOP_RESULT%
