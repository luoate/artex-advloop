@echo off
chcp 65001 >nul
REM ============================================================================
REM ARTEX AdvLoop 一键部署入口（Windows 批处理）
REM ----------------------------------------------------------------------------
REM 用途：
REM   调用 scripts\deploy.ps1 完成环境准备与首次部署：
REM   创建 Python 虚拟环境、安装依赖、生成 .env 随机密钥、检查 WSL 发行版（ADVLOOP_WSL_DISTRO）与 Docker Engine、
REM   构建六个靶场镜像，并调用 start-all.ps1 启动等。完成后自动打开控制台 http://127.0.0.1:8090。
REM
REM 流程：
REM   1) 切换 UTF-8 代码页，计算批处理所在目录的项目根路径；
REM   2) 以 -ExecutionPolicy Bypass 运行 deploy.ps1，并把返回码保存到 DEPLOY_RESULT；
REM   3) 失败时提示查看 logs\deploy.log 并停留 30 秒；成功时提示控制台地址并 3 秒后关闭；
REM   4) 以部署脚本的退出码退出。Docker 代理可通过 PowerShell 参数 -DockerProxyPort 7897 另行指定。
REM ============================================================================
setlocal EnableExtensions
title ARTEX 对抗迭代环境 - 一键部署
REM 项目根目录：当前批处理所在目录的绝对路径。
for %%I in ("%~dp0.") do set "PROJECT_ROOT=%%~fI"

echo 正在部署 ARTEX 对抗迭代环境，请稍候...
REM 调用 PowerShell 部署脚本；ProjectRoot 使用批处理所在目录。
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%PROJECT_ROOT%\scripts\deploy.ps1" -ProjectRoot "%PROJECT_ROOT%"
set "DEPLOY_RESULT=%ERRORLEVEL%"
REM 根据部署结果显示提示：失败时停留 30 秒查看 logs\deploy.log；成功时展示控制台地址并短暂延时。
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
