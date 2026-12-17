# ============================================================================
# ARTEX AdvLoop 统一停止脚本（Windows PowerShell 薄包装）
# ----------------------------------------------------------------------------
# 通用停止逻辑由跨平台启动器 ``python -m advloop down`` 完成：
#   停止控制台、六个检测网关、模型服务、Docker 靶场、ARTEX Compose 与 WSL 保持会话。
#
# 参数：
#   -ProjectRoot   必填，项目根目录（Windows 盘符路径）。
#   -WslDistro     WSL 发行版；非空时写入环境变量 ADVLOOP_WSL_DISTRO。
#   -Quiet         不等待按键，供批处理/自动回滚调用。
#   -Interactive   批处理双击入口使用：输出中文结果提示并按退出码停留。
#
# 日志写入 logs/shutdown.log（由启动器维护）。
# ============================================================================
param(
  [Parameter(Mandatory = $true)][string]$ProjectRoot,
  [string]$WslDistro = "",
  [switch]$Quiet,
  [switch]$Interactive
)

$ErrorActionPreference = "Continue"
try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false) } catch {}
$OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$env:PYTHONUTF8 = "1"
$env:PYTHONIOENCODING = "utf-8"

$root = (Resolve-Path -LiteralPath $ProjectRoot).Path
if ($WslDistro) { $env:ADVLOOP_WSL_DISTRO = $WslDistro }

$venvPython = Join-Path $root ".venv\Scripts\python.exe"
if (Test-Path -LiteralPath $venvPython) {
  $exe = $venvPython; $prefix = @()
} else {
  $python = Get-Command python -ErrorAction SilentlyContinue
  if ($python) {
    $exe = $python.Source; $prefix = @()
  } else {
    $py = Get-Command py -ErrorAction SilentlyContinue
    if (-not $py) { Write-Host "找不到 Python，无法运行停止脚本。"; exit 1 }
    $exe = $py.Source; $prefix = @("-3")
  }
}

Push-Location $root
try {
  & $exe @($prefix + @("-X", "utf8", "-m", "advloop", "down", "--root", $root))
  $code = $LASTEXITCODE
} finally {
  Pop-Location
}

if ($Interactive) {
  if ($code -ne 0) {
    Write-Host "部分服务未停止，退出码 $code；请查看 logs\shutdown.log。"
    Write-Host "窗口将在 60 秒后关闭。"
    Start-Sleep -Seconds 60
  } else {
    Write-Host "所有项目服务已停止。"
    Start-Sleep -Seconds 3
  }
} elseif (-not $Quiet) {
  Write-Host "按任意键关闭窗口。"
  if (-not [Console]::IsInputRedirected) { [void][Console]::ReadKey($true) }
}
exit $code
