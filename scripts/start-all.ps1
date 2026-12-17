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
#
# 日志写入 logs/startup.log（由启动器维护）。
# ============================================================================
param(
  [Parameter(Mandatory = $true)][string]$ProjectRoot,
  [string]$WslDistro = ""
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

Push-Location $root
try {
  & $python -X utf8 -m advloop up --root $root --open
  $code = $LASTEXITCODE
} finally {
  Pop-Location
}
exit $code
