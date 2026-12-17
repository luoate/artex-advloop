@echo off
chcp 65001 >nul
REM ============================================================================
REM ARTEX AdvLoop 停止入口（Windows 批处理）
REM ----------------------------------------------------------------------------
REM 用途：
REM   双击或脚本调用本文件，通过 PowerShell 执行 scripts\stop-all.ps1，停止：
REM   - Windows 侧控制台（8090/8092）与六个检测网关（8080-8085）进程；
REM   - WSL 内的网关、靶场容器、遗留原生靶场进程、MariaDB/PostgreSQL 与 ARTEX Compose 容器；
REM   - start-all.ps1 创建的 WSL 保持会话。
REM
REM 流程：
REM   1) 设置 UTF-8 代码页与窗口标题，计算项目根目录；
REM   2) 读取 ADVLOOP_WSL_DISTRO（未设置时由 stop-all.ps1 再读取 .env），缺省使用 DockerEngine；
REM   3) 调用 stop-all.ps1 并传入 -Quiet，非零退出码时提示查看 logs\shutdown.log 并停留 60 秒；
REM   4) 将 stop-all.ps1 的退出码作为本批处理的退出码。
REM ============================================================================
setlocal EnableExtensions
title 停止 ARTEX 对抗迭代环境
REM 项目根目录：当前批处理所在目录的绝对路径。
for %%I in ("%~dp0.") do set "PROJECT_ROOT=%%~fI"
REM WSL 发行版：优先环境变量 ADVLOOP_WSL_DISTRO，否则默认 DockerEngine。
set "WSL_DISTRO=%ADVLOOP_WSL_DISTRO%"
if "%WSL_DISTRO%"=="" set "WSL_DISTRO=DockerEngine"

REM 调用 PowerShell 停止脚本，-Quiet 表示不等待按键，由本批处理自行控制提示与延时。
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%PROJECT_ROOT%\scripts\stop-all.ps1" -ProjectRoot "%PROJECT_ROOT%" -WslDistro "%WSL_DISTRO%" -Quiet
set "STOP_RESULT=%ERRORLEVEL%"
REM 根据停止结果给出提示：失败时保留窗口 60 秒便于查看日志，成功时 3 秒后关闭。
if not "%STOP_RESULT%"=="0" (
  echo 部分服务未停止，退出码 %STOP_RESULT%；请查看 logs\shutdown.log。
  timeout /t 60
) else (
  echo 所有项目服务已停止。
  timeout /t 3 >nul
)
endlocal & exit /b %STOP_RESULT%
