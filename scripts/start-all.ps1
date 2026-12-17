# ============================================================================
# ARTEX AdvLoop 服务启动脚本（Windows PowerShell 薄包装）
# ----------------------------------------------------------------------------
# 实际启动逻辑由跨平台启动器 ``python -m advloop up`` 完成：
#   WSL 保持会话 → ARTEX Compose → 模型服务/规则回退 → 六个检测网关 → 控制台。
# 本脚本只校验虚拟环境、传递 WSL 发行版配置并调用启动器。
#
# 参数：
#   -ProjectRoot   必填，项目根目录（Windows 盘符路径）。
#   -WslDistro     WSL 发行版；非空时写入环境变量 ADVLOOP_WSL_DISTRO。
#   -Interactive   批处理双击入口使用：输出中文提示、失败后停留，并在启动成功后等待输入 STOP。
#
# 日志写入 logs/startup.log（由启动器维护）。
# ============================================================================
param(
  [Parameter(Mandatory = $true)][string]$ProjectRoot,
  [string]$WslDistro = "",
  [switch]$Interactive
)

$ErrorActionPreference = "Stop"
try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false) } catch {}
$OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$env:PYTHONUTF8 = "1"
$env:PYTHONIOENCODING = "utf-8"

$root = (Resolve-Path -LiteralPath $ProjectRoot).Path
if ($WslDistro) { $env:ADVLOOP_WSL_DISTRO = $WslDistro }
$python = Join-Path $root ".venv\Scripts\python.exe"
if (-not (Test-Path -LiteralPath $python)) {
  throw "找不到项目虚拟环境 .venv\Scripts\python.exe；请先运行 deploy-artex-advloop.bat。"
}

if ($Interactive) {
  Write-Host "正在启动 ARTEX 对抗迭代环境，请稍候..."
}

Push-Location $root
try {
  & $python -X utf8 -m advloop up --root $root --open
  $code = $LASTEXITCODE
} finally {
  Pop-Location
}

# 非交互调用（部署脚本等）直接返回启动器退出码。
if (-not $Interactive) { exit $code }

if ($code -ne 0) {
  Write-Host ""
  Write-Host "启动失败，退出码 $code。请查看 logs\startup.log。"
  Write-Host "窗口将在 60 秒后关闭。"
  Start-Sleep -Seconds 60
  exit $code
}

Write-Host ""
Write-Host "所有服务已启动。直接关闭此窗口不会自动停止后台服务。"
Write-Host "输入 STOP 并按回车，停止控制台、模型、网关、靶场和 ARTEX。"

# 只有忽略大小写后严格等于 STOP 才进入停止流程，其余输入继续等待。
# 输入被重定向（脚本/管道测试）时 Read-Host 不会读取管道内容，改用控制台标准输入；
# 读到 EOF 时直接结束等待，避免空转，同时保持后台服务运行。
$stdinRedirected = [Console]::IsInputRedirected
while ($true) {
  if ($stdinRedirected) {
    $stopText = [Console]::In.ReadLine()
    if ($null -eq $stopText) {
      Write-Host ""
      Write-Host "输入已结束，服务继续运行。"
      exit 0
    }
  } else {
    $stopText = Read-Host "Type STOP and press Enter to stop all services"
  }
  if ($stopText -and $stopText.Trim() -ieq "STOP") { break }
  Write-Host "未输入 STOP，服务继续运行。"
}

$stopScript = Join-Path $PSScriptRoot "stop-all.ps1"
$stopArgs = @("-ProjectRoot", $root, "-Quiet")
if ($WslDistro) { $stopArgs += @("-WslDistro", $WslDistro) }
& powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $stopScript @stopArgs
$stopCode = $LASTEXITCODE
if ($stopCode -ne 0) {
  Write-Host ""
  Write-Host "停止流程未能完整完成，请查看 logs\shutdown.log。"
  Write-Host "窗口将在 60 秒后关闭。"
  Start-Sleep -Seconds 60
} else {
  Write-Host ""
  Write-Host "所有项目服务已停止。"
  Start-Sleep -Seconds 3
}
exit $stopCode
