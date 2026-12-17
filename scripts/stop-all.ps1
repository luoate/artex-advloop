# ============================================================================
# ARTEX AdvLoop 统一停止脚本（Windows PowerShell）
# ----------------------------------------------------------------------------
# 用途：
#   停止本项目的全部服务（通常由 stop-artex-advloop.bat 或 start-all.ps1 回滚调用）：
#   1) 按端口与命令行特征停止 Windows 侧的 8090/8092 控制台及 8080-8085 检测网关进程；
#   2) 通过 WSL 执行 scripts/stop-services-wsl.sh，停止 WSL 内网关、靶场容器、遗留原生进程、
#      MariaDB/PostgreSQL 以及 ARTEX Compose 服务；
#   3) 根据 .local/wsl-keepalive.pid 停止 start-all.ps1 启动的 WSL 保持会话（sleep infinity）。
#
# 参数：
#   -ProjectRoot   必填，项目根目录（必须是 Windows 盘符路径，以便换算为 WSL /mnt/<drive>/... 路径）。
#   -WslDistro     WSL 发行版；留空时依次读取环境变量 ADVLOOP_WSL_DISTRO、项目 .env、默认 DockerEngine。
#   -Quiet         不打印“按任意键关闭窗口”也不等待按键，供脚本/自动回滚调用。
#
# 失败处理：
#   任何一步失败都会把 $script:Errors 置 1，但流程仍尽量继续清理其余服务；
#   最终以 $script:Errors 作为退出码，并写入 logs/shutdown.log。
# ============================================================================
param(
  [Parameter(Mandatory = $true)][string]$ProjectRoot,
  [string]$WslDistro = "",
  [switch]$Quiet
)

# 停止流程要求尽量清理所有资源，因此错误不中断后续步骤，改为累计错误标记。
$ErrorActionPreference = "Continue"
# 统一设置控制台与 PowerShell 输出为无 BOM UTF-8，避免中文日志乱码。
try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false) } catch {}
$OutputEncoding = New-Object System.Text.UTF8Encoding($false)
# 解析项目根目录、准备 logs/shutdown.log 与错误计数。
$root = (Resolve-Path -LiteralPath $ProjectRoot).Path
$logDir = Join-Path $root "logs"
New-Item -ItemType Directory -Force -Path $logDir | Out-Null

# 读取项目 .env 中指定键的值；文件或键不存在时返回空串。
function Get-DotEnvValue([string]$Key) {
  $envFile = if ($env:ADVLOOP_ENV_FILE) { $env:ADVLOOP_ENV_FILE } else { Join-Path $root ".env" }
  if (-not (Test-Path -LiteralPath $envFile)) { return "" }
  foreach ($line in Get-Content -LiteralPath $envFile -Encoding UTF8) {
    if ($line -match "^\s*(?:export\s+)?$([regex]::Escape($Key))\s*=\s*(.*)$") {
      $value = $Matches[1].Trim()
      if ($value -match "^'(.*)'$") { return $Matches[1] }
      if ($value -match '^"(.*)"$') { return $Matches[1] }
      return ($value -replace "\s+#.*$", "").Trim()
    }
  }
  return ""
}

# 统一 WSL 发行版配置：命令行参数 > 环境变量 ADVLOOP_WSL_DISTRO > .env > DockerEngine。
if (-not $WslDistro) {
  if ($env:ADVLOOP_WSL_DISTRO) { $WslDistro = $env:ADVLOOP_WSL_DISTRO }
  else {
    $fromEnvFile = Get-DotEnvValue "ADVLOOP_WSL_DISTRO"
    if ($fromEnvFile) { $WslDistro = $fromEnvFile } else { $WslDistro = "DockerEngine" }
  }
}
$logPath = Join-Path $logDir "shutdown.log"
$script:Errors = 0

# 输出带时间戳的日志到控制台和 logs/shutdown.log。
function Write-Log([string]$Message) {
  $line = "[{0}] {1}" -f (Get-Date -Format "yyyy-MM-dd HH:mm:ss"), $Message
  Write-Host $line
  Add-Content -LiteralPath $logPath -Value $line -Encoding UTF8
}

# 按端口停止本项目的监听进程：
# - 找出监听指定端口的进程 PID；
# - 只有命令行匹配 $ExpectedCommand 正则的进程才会被强制结束，
#   防止端口被其他程序占用时误杀（例如 dashboard\.server 或 gateway\.proxy）。
function Stop-ProjectListeners([int[]]$Ports, [string]$ExpectedCommand) {
  $owners = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
    Where-Object { $_.LocalPort -in $Ports } |
    Select-Object -ExpandProperty OwningProcess -Unique
  foreach ($id in $owners) {
    $owner = Get-CimInstance Win32_Process -Filter "ProcessId = $id"
    if ($owner -and $owner.CommandLine -match $ExpectedCommand) {
      Stop-Process -Id $id -Force -ErrorAction SilentlyContinue
      Write-Log "已停止 PID $id（$($owner.CommandLine)）。"
    }
  }
}

Write-Log "开始停止 ARTEX AdvLoop 服务。"
# [1/2] 停止 Windows 侧进程：控制台监听 8090（健康/辅助端口 8092）、六个检测网关 8080-8085。
Write-Log "[1/2] 停止控制台与检测网关进程。"
Stop-ProjectListeners -Ports @(8090, 8092) -ExpectedCommand "dashboard\.server"
Stop-ProjectListeners -Ports @(8080, 8081, 8082, 8083, 8084, 8085) -ExpectedCommand "gateway\.proxy"

# [2/2] 调用 WSL 内的 stop-services-wsl.sh 清理容器、数据库和遗留原生靶场进程。
Write-Log "[2/2] 停止 WSL 网关、靶场、MariaDB 与 ARTEX 容器。"
$scriptPath = Join-Path $root "scripts\stop-services-wsl.sh"
$windowsPath = $root
if ($windowsPath.Length -lt 3 -or $windowsPath[1] -ne ':' -or $windowsPath[2] -notin @('\', '/')) {
  Write-Log "项目路径不是受支持的 Windows 盘符路径，WSL 服务未停止。"
  $script:Errors = 1
} else {
  # 将 Windows 路径转换为 WSL 路径后执行停止脚本；逐行记录输出（去除 NUL），非 0 退出码标记失败。
  $drive = $windowsPath.Substring(0, 1).ToLowerInvariant()
  $relative = $windowsPath.Substring(3).Replace('\', '/')
  $wslRoot = "/mnt/$drive/$relative"
  $linuxScript = "$wslRoot/scripts/stop-services-wsl.sh"
  $wslOutput = & wsl.exe -d $WslDistro -e bash $linuxScript 2>&1
  $wslCode = $LASTEXITCODE
  foreach ($line in $wslOutput) { Write-Log (([string]$line).Replace([string][char]0, "")) }
  if ($wslCode -ne 0) {
    Write-Log "WSL 停止脚本退出码 $wslCode。"
    $script:Errors = 1
  }
}

if ($script:Errors -eq 0) { Write-Log "停止流程完成。" }
else { Write-Log "停止流程部分失败；请检查 logs\shutdown.log。" }

# 停止 start-all.ps1 建立的 WSL 保持会话：
# 读取 .local/wsl-keepalive.pid，确认对应进程仍是该发行版的 wsl.exe 且命令为 sleep infinity 后再结束，
# 避免 PID 被系统复用后误杀其他进程；无论是否匹配都删除 PID 文件。
$keepAlivePidPath = Join-Path $root ".local\wsl-keepalive.pid"
if (Test-Path -LiteralPath $keepAlivePidPath) {
  $keepAlivePid = 0
  if ([int]::TryParse((Get-Content -LiteralPath $keepAlivePidPath -Raw).Trim(), [ref]$keepAlivePid)) {
    $keepAlive = Get-CimInstance Win32_Process -Filter "ProcessId = $keepAlivePid" -ErrorAction SilentlyContinue
    if ($keepAlive -and $keepAlive.Name -eq "wsl.exe" -and
        $keepAlive.CommandLine -match [regex]::Escape($WslDistro) -and
        $keepAlive.CommandLine -match "sleep\s+infinity") {
      Stop-Process -Id $keepAlivePid -Force -ErrorAction SilentlyContinue
      Write-Log "已停止 WSL 发行版 $WslDistro 的保持会话（PID $keepAlivePid）。"
    }
  }
  Remove-Item -LiteralPath $keepAlivePidPath -Force -ErrorAction SilentlyContinue
}

# 非静默模式（如双击 stop-artex-advloop.bat）下等待用户按键再关闭窗口，便于查看结果；
# 输入被重定向时跳过 ReadKey，避免自动化调用卡住。
if (-not $Quiet) { Write-Host "按任意键关闭窗口。"; if (-not [Console]::IsInputRedirected) { [void][Console]::ReadKey($true) } }
exit $script:Errors
