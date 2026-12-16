param(
  [Parameter(Mandatory = $true)][string]$ProjectRoot,
  [string]$WslDistro = "DockerEngine"
)

$ErrorActionPreference = "Stop"
# Keep native tools (python/wsl) and PowerShell on UTF-8 even when the console
# code page differs, otherwise Chinese output arrives as mojibake.
try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false) } catch {}
$OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$env:PYTHONUTF8 = "1"
$env:PYTHONIOENCODING = "utf-8"
$root = (Resolve-Path -LiteralPath $ProjectRoot).Path
$logDir = Join-Path $root "logs"
$logPath = Join-Path $logDir "startup.log"
New-Item -ItemType Directory -Force -Path $logDir | Out-Null
$script:LogPath = $logPath
$script:WslDistro = $WslDistro
$exitCode = 0
$wslKeepAlivePidPath = Join-Path $root ".local\wsl-keepalive.pid"

function Write-Log([string]$Message) {
  $line = "[{0}] {1}" -f (Get-Date -Format "yyyy-MM-dd HH:mm:ss"), $Message
  Write-Host $line
  Add-Content -LiteralPath $script:LogPath -Value $line -Encoding UTF8
}

function Quote-Bash([string]$Value) {
  if ($Value.Contains("'")) { throw "路径或参数包含不支持的单引号：$Value" }
  return "'$Value'"
}

function Get-WslRoot {
  if ($root.Length -lt 3 -or $root[1] -ne ':' -or $root[2] -notin @('\', '/')) {
    throw "项目路径不是受支持的 Windows 盘符路径：$root"
  }
  $drive = $root.Substring(0, 1).ToLowerInvariant()
  $relative = $root.Substring(3).Replace('\', '/')
  return "/mnt/$drive/$relative"
}

function Invoke-WslBash([string]$Command) {
  $previousErrorAction = $ErrorActionPreference
  $ErrorActionPreference = "Continue"
  try {
    $output = & wsl.exe -d $script:WslDistro -e bash -lc $Command 2>&1
    $code = $LASTEXITCODE
  } finally {
    $ErrorActionPreference = $previousErrorAction
  }
  foreach ($line in $output) { Write-Log (([string]$line).Replace([string][char]0, "")) }
  if ($code -ne 0) { throw "WSL 命令失败，退出码 $code" }
}

function Start-WslKeepAlive {
  New-Item -ItemType Directory -Force -Path (Split-Path -Parent $wslKeepAlivePidPath) | Out-Null
  if (Test-Path -LiteralPath $wslKeepAlivePidPath) {
    $savedPid = 0
    if ([int]::TryParse((Get-Content -LiteralPath $wslKeepAlivePidPath -Raw).Trim(), [ref]$savedPid)) {
      $existing = Get-CimInstance Win32_Process -Filter "ProcessId = $savedPid" -ErrorAction SilentlyContinue
      if ($existing -and $existing.Name -eq "wsl.exe" -and
          $existing.CommandLine -match [regex]::Escape($WslDistro) -and
          $existing.CommandLine -match "sleep\s+infinity") {
        Write-Log "复用 DockerEngine WSL 保持会话（PID $savedPid）。"
        return
      }
    }
    Remove-Item -LiteralPath $wslKeepAlivePidPath -Force -ErrorAction SilentlyContinue
  }

  $wslExe = (Get-Command wsl.exe -ErrorAction Stop).Source
  $keepAlive = Start-Process -FilePath $wslExe `
    -ArgumentList @("-d", $WslDistro, "-e", "sleep", "infinity") `
    -WindowStyle Hidden -PassThru
  Start-Sleep -Milliseconds 500
  $keepAlive.Refresh()
  if ($keepAlive.HasExited) {
    Remove-Item -LiteralPath $wslKeepAlivePidPath -Force -ErrorAction SilentlyContinue
    throw "无法保持 WSL 发行版 $WslDistro 运行。"
  }
  Set-Content -LiteralPath $wslKeepAlivePidPath -Value $keepAlive.Id -Encoding ASCII
  Write-Log "已启动 DockerEngine WSL 保持会话（PID $($keepAlive.Id)）。"
}

function Stop-ExistingConsole {
  $owners = Get-NetTCPConnection -LocalPort 8090 -State Listen -ErrorAction SilentlyContinue |
    Select-Object -ExpandProperty OwningProcess -Unique
  foreach ($id in $owners) {
    $owner = Get-CimInstance Win32_Process -Filter "ProcessId = $id"
    if (-not $owner -or $owner.CommandLine -notmatch "dashboard\.server") {
      throw "8090 端口被非本项目进程占用（PID $id），为避免误停未继续启动。"
    }
    Stop-Process -Id $id -Force
    Write-Log "已替换旧控制台进程 PID $id。"
  }
}

try {
  Write-Log "启动请求。"
  if (-not (Test-Path -LiteralPath (Join-Path $root ".venv\Scripts\python.exe"))) {
    throw "找不到项目虚拟环境 .venv\Scripts\python.exe。"
  }
  $wslRoot = Get-WslRoot
  $qWslRoot = Quote-Bash $wslRoot

  Write-Log "保持 DockerEngine WSL 会话运行，防止后台容器因命令结束而停止。"
  Start-WslKeepAlive

  Write-Log "[1/6] 启动 ARTEX。"
  if (Test-Path -LiteralPath (Join-Path $root "artex\.env")) {
    $qArtexRoot = Quote-Bash "$wslRoot/artex"
    Invoke-WslBash "cd $qArtexRoot && docker compose up -d"
  } else {
    Write-Log "没有 artex\.env，跳过 ARTEX。"
  }

  Write-Log "[2/6] 跳过靶场启动。所有靶场默认关闭，创建实验时按需启动所选靶场。"

  $settingsPath = Join-Path $root ".local\detector.json"
  $mode = "block"
  $threshold = "0.5"
  $detector = "model"
  $modelId = ""
  if (Test-Path -LiteralPath $settingsPath) {
    $saved = Get-Content -LiteralPath $settingsPath -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($saved.mode -in @("observe", "block")) { $mode = [string]$saved.mode }
    if ($null -ne $saved.threshold) { $threshold = [Convert]::ToString([double]$saved.threshold, [Globalization.CultureInfo]::InvariantCulture) }
    if ($saved.detector -in @("rules", "model")) { $detector = [string]$saved.detector }
    if ($saved.model_id) { $modelId = [string]$saved.model_id }
  }
  $python = Join-Path $root ".venv\Scripts\python.exe"
  $runtimeArgs = @("-X", "utf8", "-m", "gateway.detector.runtime")
  Push-Location $root
  try {
    if ($detector -eq "model") {
      Write-Log "[3/6] 准备模型推理服务（$modelId）。"
      if ($modelId) { $runtimeOutput = & $python @runtimeArgs start $modelId --root $root 2>&1 }
      else { $runtimeOutput = & $python @runtimeArgs start --root $root 2>&1 }
      $runtimeCode = $LASTEXITCODE
      foreach ($line in $runtimeOutput) { Write-Log ([string]$line) }
      if ($runtimeCode -ne 0) {
        Write-Log "模型服务未就绪，回退到 Rules 检测器。"
        $detector = "rules"
        if ($modelId) { $null = & $python @runtimeArgs stop $modelId --root $root 2>&1 }
        else { $null = & $python @runtimeArgs stop --root $root 2>&1 }
      }
    } else {
      Write-Log "[3/6] 准备规则检测器。"
      $cleanupOutput = & $python @runtimeArgs stop-all --root $root 2>&1
      foreach ($line in $cleanupOutput) { Write-Log ([string]$line) }
    }
  } finally {
    Pop-Location
  }

  Write-Log "[4/6] 重启六个检测网关。"
  $gatewayModelProfile = if ($detector -eq "model") { $modelId } else { "" }
  $gatewayAssignments = @(
    "GATEWAY_MODE=$(Quote-Bash $mode)",
    "GATEWAY_DETECTOR=$(Quote-Bash $detector)",
    "GATEWAY_THRESHOLD=$(Quote-Bash $threshold)",
    "GATEWAY_MODEL_PROFILE=$(Quote-Bash $gatewayModelProfile)"
  ) -join " "
  $gatewayCommand = "cd $qWslRoot && $gatewayAssignments bash scripts/gateways.sh restart"
  Invoke-WslBash $gatewayCommand

  Write-Log "[5/6] 启动控制台后台进程。"
  Stop-ExistingConsole
  $python = Join-Path $root ".venv\Scripts\python.exe"
  $oldConsolePort = $env:CONSOLE_PORT
  $env:CONSOLE_PORT = "8090"
  try {
    $null = Start-Process -FilePath $python -ArgumentList @("-m", "dashboard.server") `
      -WorkingDirectory $root -WindowStyle Hidden -RedirectStandardOutput (Join-Path $logDir "dashboard.out.log") `
      -RedirectStandardError (Join-Path $logDir "dashboard.err.log") -PassThru
  } finally {
    if ($null -eq $oldConsolePort) { Remove-Item Env:CONSOLE_PORT -ErrorAction SilentlyContinue }
    else { $env:CONSOLE_PORT = $oldConsolePort }
  }
  $ready = $false
  for ($attempt = 0; $attempt -lt 15; $attempt++) {
    try {
      $null = Invoke-RestMethod -Uri "http://127.0.0.1:8090/api/campaign-live" -TimeoutSec 2
      $ready = $true
      break
    } catch { Start-Sleep -Seconds 1 }
  }
  if (-not $ready) { throw "控制台未能就绪；请查看 logs\dashboard.err.log。" }

  Write-Log "[6/6] 服务已就绪：http://127.0.0.1:8090。"
  Start-Process "http://127.0.0.1:8090"
  Write-Host "所有服务已就绪。关闭流程由启动批处理窗口管理。"
} catch {
  Write-Log "错误：$($_.Exception.Message)"
  $exitCode = 1
  Write-Log "启动未完成，尝试清理已启动的服务。"
  $rollbackArgs = @(
    "-NoLogo", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", (Join-Path $PSScriptRoot "stop-all.ps1"),
    "-ProjectRoot", $root, "-WslDistro", $WslDistro, "-Quiet"
  )
  $rollbackOutput = & powershell.exe @rollbackArgs 2>&1
  $rollbackCode = $LASTEXITCODE
  foreach ($line in $rollbackOutput) { Write-Log ([string]$line) }
  if ($rollbackCode -ne 0) { Write-Log "自动清理失败，请手动运行 stop-artex-advloop.bat。" }
} finally {
  Write-Log "会话结束，退出码 $exitCode。"
}

exit $exitCode
