# ============================================================================
# ARTEX AdvLoop 一键部署脚本（Windows PowerShell 薄包装）
# ----------------------------------------------------------------------------
# 通用部署逻辑已迁移到跨平台启动器 ``python -m advloop bootstrap``；
# 本脚本只负责选择 Python 解释器、传递参数并调用启动器。
#
# 参数：
#   -ProjectRoot       项目根目录（必须位于 Windows 盘符路径）。
#   -WslDistro         运行 Docker Engine 的 WSL 发行版；非空时写入环境变量
#                      ADVLOOP_WSL_DISTRO 传给启动器。
#   -DockerProxyPort   Docker 拉取代理端口；大于 0 时传给启动器配置 dockerd 代理。
#   -SkipLabImages     跳过六个靶场镜像构建。
#   -NoStart           bootstrap 完成后不启动服务。
#   -Interactive       批处理双击入口使用：输出中文进度提示并在结束/失败后停留。
#
# 日志写入 logs/deploy.log（由启动器维护）。
# ============================================================================
param(
  [string]$ProjectRoot = "",
  [string]$WslDistro = "",
  [int]$DockerProxyPort = 0,
  [switch]$SkipLabImages,
  [switch]$NoStart,
  [switch]$Interactive
)

$ErrorActionPreference = "Stop"
try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false) } catch {}
$OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$env:PYTHONUTF8 = "1"
$env:PYTHONIOENCODING = "utf-8"

if (-not $ProjectRoot) { $ProjectRoot = Split-Path -Parent $PSScriptRoot }
$root = (Resolve-Path -LiteralPath $ProjectRoot).Path
if ($WslDistro) { $env:ADVLOOP_WSL_DISTRO = $WslDistro }

# 选择可执行的 Python：优先已有 .venv，其次 PATH 中的 python / py -3。
function Resolve-BootstrapPython {
  $venvPython = Join-Path $root ".venv\Scripts\python.exe"
  if (Test-Path -LiteralPath $venvPython) { return @{ Exe = $venvPython; Args = @() } }
  $python = Get-Command python -ErrorAction SilentlyContinue
  if ($python) { return @{ Exe = $python.Source; Args = @() } }
  $py = Get-Command py -ErrorAction SilentlyContinue
  if ($py) { return @{ Exe = $py.Source; Args = @("-3") } }
  throw "找不到 Python 3.11+，请先安装并加入 PATH。"
}

$choice = Resolve-BootstrapPython
if ($Interactive) { Write-Host "正在部署 ARTEX 对抗迭代环境，请稍候..." }
$bootstrapArgs = @("-X", "utf8", "-m", "advloop", "bootstrap", "--root", $root)
if ($SkipLabImages) { $bootstrapArgs += "--skip-lab-images" }
if ($DockerProxyPort -gt 0) { $bootstrapArgs += @("--docker-proxy-port", [string]$DockerProxyPort) }

Push-Location $root
try {
  & $choice.Exe @($choice.Args + $bootstrapArgs)
  $code = $LASTEXITCODE
} finally {
  Pop-Location
}
if ($code -ne 0) {
  if ($Interactive) {
    Write-Host ""
    Write-Host "部署失败，退出码 $code。请查看 logs\deploy.log。"
    Write-Host "窗口将在 30 秒后关闭。"
    Start-Sleep -Seconds 30
  }
  exit $code
}

if ($NoStart) { exit 0 }

# bootstrap 可能刚创建了 .venv，启动服务时重新选择虚拟环境解释器。
$choice = Resolve-BootstrapPython
Push-Location $root
try {
  & $choice.Exe @($choice.Args + @("-X", "utf8", "-m", "advloop", "up", "--root", $root, "--open"))
  $code = $LASTEXITCODE
} finally {
  Pop-Location
}

if ($Interactive) {
  if ($code -ne 0) {
    Write-Host ""
    Write-Host "部署失败，退出码 $code。请查看 logs\deploy.log。"
    Write-Host "窗口将在 30 秒后关闭。"
    Start-Sleep -Seconds 30
  } else {
    Write-Host ""
    Write-Host "部署完成。控制台：http://127.0.0.1:8090"
    Start-Sleep -Seconds 3
  }
}
exit $code
