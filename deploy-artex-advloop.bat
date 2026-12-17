@echo off
setlocal EnableExtensions
title ARTEX AdvLoop - Deploy
rem ASCII-only wrapper: cmd.exe misparses UTF-8 text inside .bat files.
rem Chinese prompts live in scripts\deploy.ps1 (-Interactive).
for %%I in ("%~dp0.") do set "PROJECT_ROOT=%%~fI"
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%PROJECT_ROOT%\scripts\deploy.ps1" -ProjectRoot "%PROJECT_ROOT%" -Interactive
exit /b %ERRORLEVEL%
