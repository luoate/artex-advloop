@echo off
setlocal EnableExtensions
title ARTEX AdvLoop
rem ASCII-only wrapper: cmd.exe misparses UTF-8 text inside .bat files.
rem Chinese prompts and the STOP wait loop live in scripts\start-all.ps1 (-Interactive).
for %%I in ("%~dp0.") do set "PROJECT_ROOT=%%~fI"
set "WSL_DISTRO=%ADVLOOP_WSL_DISTRO%"
if "%WSL_DISTRO%"=="" set "WSL_DISTRO=DockerEngine"
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%PROJECT_ROOT%\scripts\start-all.ps1" -ProjectRoot "%PROJECT_ROOT%" -WslDistro "%WSL_DISTRO%" -Interactive
exit /b %ERRORLEVEL%
