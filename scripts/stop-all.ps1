param(
  [Parameter(Mandatory = $true)][string]$ProjectRoot,
  [string]$WslDistro = "DockerEngine",
  [switch]$Quiet
)

$ErrorActionPreference = "Continue"
try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false) } catch {}
$OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$root = (Resolve-Path -LiteralPath $ProjectRoot).Path
$logDir = Join-Path $root "logs"
New-Item -ItemType Directory -Force -Path $logDir | Out-Null
$logPath = Join-Path $logDir "shutdown.log"
$script:Errors = 0

function Write-Log([string]$Message) {
  $line = "[{0}] {1}" -f (Get-Date -Format "yyyy-MM-dd HH:mm:ss"), $Message
  Write-Host $line
  Add-Content -LiteralPath $logPath -Value $line -Encoding UTF8
}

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
Write-Log "[1/2] 停止控制台与检测网关进程。"
Stop-ProjectListeners -Ports @(8090, 8092) -ExpectedCommand "dashboard\.server"
Stop-ProjectListeners -Ports @(8080, 8081, 8082, 8083, 8084, 8085) -ExpectedCommand "gateway\.proxy"

Write-Log "[2/2] 停止 WSL 网关、靶场、MariaDB 与 ARTEX 容器。"
$scriptPath = Join-Path $root "scripts\stop-services-wsl.sh"
$windowsPath = $root
if ($windowsPath.Length -lt 3 -or $windowsPath[1] -ne ':' -or $windowsPath[2] -notin @('\', '/')) {
  Write-Log "项目路径不是受支持的 Windows 盘符路径，WSL 服务未停止。"
  $script:Errors = 1
} else {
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

$keepAlivePidPath = Join-Path $root ".local\wsl-keepalive.pid"
if (Test-Path -LiteralPath $keepAlivePidPath) {
  $keepAlivePid = 0
  if ([int]::TryParse((Get-Content -LiteralPath $keepAlivePidPath -Raw).Trim(), [ref]$keepAlivePid)) {
    $keepAlive = Get-CimInstance Win32_Process -Filter "ProcessId = $keepAlivePid" -ErrorAction SilentlyContinue
    if ($keepAlive -and $keepAlive.Name -eq "wsl.exe" -and
        $keepAlive.CommandLine -match [regex]::Escape($WslDistro) -and
        $keepAlive.CommandLine -match "sleep\s+infinity") {
      Stop-Process -Id $keepAlivePid -Force -ErrorAction SilentlyContinue
      Write-Log "已停止 DockerEngine WSL 保持会话（PID $keepAlivePid）。"
    }
  }
  Remove-Item -LiteralPath $keepAlivePidPath -Force -ErrorAction SilentlyContinue
}

if (-not $Quiet) { Write-Host "按任意键关闭窗口。"; if (-not [Console]::IsInputRedirected) { [void][Console]::ReadKey($true) } }
exit $script:Errors
