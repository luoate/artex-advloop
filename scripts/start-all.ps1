# ============================================================================
# ARTEX AdvLoop 服务启动脚本（Windows PowerShell）
# ----------------------------------------------------------------------------
# 用途：
#   在 Windows 宿主机启动整套服务（通常由 start-artex-advloop.bat 或 deploy.ps1 调用）：
#   1) 建立隐藏的 WSL 保持会话（sleep infinity），防止命令结束后 WSL 被回收导致后台 Docker 容器停止；
#   2) 在 WSL 的 artex 目录执行 docker compose up -d 启动 ARTEX（无 artex/.env 则跳过）；
#   3) 默认不启动任何靶场——六个靶场按需在创建实验时由 labs-docker.sh 启动；
#   4) 读取 .local/detector.json 的检测器设置（mode/detector/threshold/model_id），
#      通过 gateway.detector.runtime 启动指定模型推理服务；模型未就绪时自动回退到 rules；
#   5) 设置 GATEWAY_* 环境变量并调用 scripts/gateways.sh restart 重启 8080-8085 六个检测网关；
#   6) 停止旧控制台进程后，在后台以 `python -m dashboard.server` 启动 8090 控制台并轮询
#      /api/campaign-live 等待就绪，最后打开浏览器。
#
# 参数：
#   -ProjectRoot   必填，项目根目录（必须位于 Windows 盘符路径，以便换算成 /mnt/<drive>/...）。
#   -WslDistro     WSL 发行版；留空时依次读取环境变量 ADVLOOP_WSL_DISTRO、项目 .env、默认 DockerEngine。
#
# 依赖：
#   Windows PowerShell、.venv\Scripts\python.exe、wsl.exe 及目标发行版内的 Docker Engine、
#   已启动的 ARTEX Compose（artex/.env）、.local/detector.json（可选，缺省 mode=block/detector=model/threshold=0.5）。
#
# 副作用与失败处理：
#   写入 logs/startup.log、logs/dashboard.out.log、logs/dashboard.err.log 与 .local/wsl-keepalive.pid；
#   会替换监听 8090 的旧控制台进程（仅当命令行匹配 dashboard.server，否则拒绝误杀）；
#   任意步骤失败会在 catch 中调用 stop-all.ps1 -Quiet 回滚已启动服务，并以退出码 1 结束。
# ============================================================================
param(
  [Parameter(Mandatory = $true)][string]$ProjectRoot,
  [string]$WslDistro = ""
)

# 原生工具（python/wsl）输出中文时可能受 Windows 控制台代码页影响，这里统一为 UTF-8 输出，
# 避免日志出现乱码。
$ErrorActionPreference = "Stop"
try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false) } catch {}
$OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$env:PYTHONUTF8 = "1"
$env:PYTHONIOENCODING = "utf-8"
# 解析项目根目录、日志路径与 WSL 保持会话 PID 文件路径。
$root = (Resolve-Path -LiteralPath $ProjectRoot).Path
$logDir = Join-Path $root "logs"
$logPath = Join-Path $logDir "startup.log"
New-Item -ItemType Directory -Force -Path $logDir | Out-Null
$script:LogPath = $logPath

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
$script:WslDistro = $WslDistro
$exitCode = 0
$wslKeepAlivePidPath = Join-Path $root ".local\wsl-keepalive.pid"

# 统一日志输出：控制台 + logs/startup.log，带 yyyy-MM-dd HH:mm:ss 时间戳。
function Write-Log([string]$Message) {
  $line = "[{0}] {1}" -f (Get-Date -Format "yyyy-MM-dd HH:mm:ss"), $Message
  Write-Host $line
  Add-Content -LiteralPath $script:LogPath -Value $line -Encoding UTF8
}

# 将参数安全包装为 Bash 单引号字符串；拒绝包含单引号的值，避免 WSL 命令行转义出错。
function Quote-Bash([string]$Value) {
  if ($Value.Contains("'")) { throw "路径或参数包含不支持的单引号：$Value" }
  return "'$Value'"
}

# 将 Windows 盘符路径映射为 WSL 的 /mnt/<drive>/... 路径；仅支持 C:\ 这类本地盘符路径。
function Get-WslRoot {
  if ($root.Length -lt 3 -or $root[1] -ne ':' -or $root[2] -notin @('\', '/')) {
    throw "项目路径不是受支持的 Windows 盘符路径：$root"
  }
  $drive = $root.Substring(0, 1).ToLowerInvariant()
  $relative = $root.Substring(3).Replace('\', '/')
  return "/mnt/$drive/$relative"
}

# 在指定 WSL 发行版内执行 bash -lc 命令：
# - 临时将 ErrorActionPreference 设为 Continue，防止原生命令写 stderr 时误触发终止，同时保留退出码判断；
# - 合并 stdout/stderr 逐行写入日志，并清除 WSL 输出中的 NUL 字符；
# - 退出码非 0 时抛出异常。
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

# 启动（或复用）一个隐藏的 `wsl.exe -d <distro> -e sleep infinity` 进程。
# 目的：WSL 发行版在最后一个前台进程退出后可能自动关闭，从而停止其中由 dockerd 管理的后台容器；
# sleep infinity 让发行版保持存活，直到 stop-all.ps1 根据 PID 文件主动结束它。
# 先读取 .local/wsl-keepalive.pid，核对 PID 仍是本发行版的 wsl.exe 且命令行包含 sleep infinity，
# 匹配则复用；否则清理陈旧 PID 文件并重新启动。
function Start-WslKeepAlive {
  New-Item -ItemType Directory -Force -Path (Split-Path -Parent $wslKeepAlivePidPath) | Out-Null
  if (Test-Path -LiteralPath $wslKeepAlivePidPath) {
    $savedPid = 0
    if ([int]::TryParse((Get-Content -LiteralPath $wslKeepAlivePidPath -Raw).Trim(), [ref]$savedPid)) {
      $existing = Get-CimInstance Win32_Process -Filter "ProcessId = $savedPid" -ErrorAction SilentlyContinue
      if ($existing -and $existing.Name -eq "wsl.exe" -and
          $existing.CommandLine -match [regex]::Escape($WslDistro) -and
          $existing.CommandLine -match "sleep\s+infinity") {
        Write-Log "复用 WSL 发行版 $($script:WslDistro) 的保持会话（PID $savedPid）。"
        return
      }
    }
    Remove-Item -LiteralPath $wslKeepAlivePidPath -Force -ErrorAction SilentlyContinue
  }

  # 以隐藏窗口启动保持会话，等待 500ms 后检查进程是否已退出；成功则记录 PID 供停止脚本使用。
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
  Write-Log "已启动 WSL 发行版 $($script:WslDistro) 的保持会话（PID $($keepAlive.Id)）。"
}

# 启动前的控制台清理：检查 8090 端口监听者，仅当进程命令行匹配 dashboard.server 时才强制结束；
# 如果端口被其他程序占用则拒绝继续，防止误杀用户的其他服务。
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

# 主启动流程；异常时进入 catch 回滚。
try {
  Write-Log "启动请求。"
  # 前置检查：虚拟环境必须已由 deploy.ps1 或手动创建。
  if (-not (Test-Path -LiteralPath (Join-Path $root ".venv\Scripts\python.exe"))) {
    throw "找不到项目虚拟环境 .venv\Scripts\python.exe。"
  }
  $wslRoot = Get-WslRoot
  $qWslRoot = Quote-Bash $wslRoot

  # 保持 WSL 会话存活，避免后续 docker compose 启动的容器随 wsl 命令退出而停止。
  Write-Log "保持 WSL 发行版 $($script:WslDistro) 会话运行，防止后台容器因命令结束而停止。"
  Start-WslKeepAlive

  # [1/6] 启动 ARTEX：仅当 artex/.env 存在时执行 docker compose up -d，否则跳过。
  Write-Log "[1/6] 启动 ARTEX。"
  if (Test-Path -LiteralPath (Join-Path $root "artex\.env")) {
    $qArtexRoot = Quote-Bash "$wslRoot/artex"
    Invoke-WslBash "cd $qArtexRoot && docker compose up -d"
  } else {
    Write-Log "没有 artex\.env，跳过 ARTEX。"
  }

  # [2/6] 靶场采用按需启动策略：启动时不拉起任何靶场，创建实验时再调用 labs-docker.sh start。
  Write-Log "[2/6] 跳过靶场启动。所有靶场默认关闭，创建实验时按需启动所选靶场。"

  # 读取控制台保存的检测器配置 .local/detector.json：
  # mode 为 observe/block；detector 为 rules/model；threshold 为 0-1 浮点阈值；model_id 指定模型配置名。
  # 文件不存在或字段非法时使用默认值（block / model / 0.5 / 空模型 ID）。
  $settingsPath = Join-Path $root ".local\detector.json"
  $mode = "block"
  $threshold = "0.5"
  $detector = "model"
  $modelId = ""
  if (Test-Path -LiteralPath $settingsPath) {
    $saved = Get-Content -LiteralPath $settingsPath -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($saved.mode -in @("observe", "block")) { $mode = [string]$saved.mode }
    # 用 InvariantCulture 转字符串，确保传给 Bash 的阈值始终是小数点格式（0.5 而非 0,5）。
    if ($null -ne $saved.threshold) { $threshold = [Convert]::ToString([double]$saved.threshold, [Globalization.CultureInfo]::InvariantCulture) }
    if ($saved.detector -in @("rules", "model")) { $detector = [string]$saved.detector }
    if ($saved.model_id) { $modelId = [string]$saved.model_id }
  }
  $python = Join-Path $root ".venv\Scripts\python.exe"
  $runtimeArgs = @("-X", "utf8", "-m", "gateway.detector.runtime")
  Push-Location $root
  try {
    # [3/6] 检测器准备：
    # - model 模式：调用 gateway.detector.runtime start [model_id] --root <root> 拉起本地模型推理服务；
    #   若失败或模型未就绪，记录日志、停止相关模型进程并回退为 rules；
    # - rules 模式：执行 runtime stop-all 清理任何残留模型服务，避免占用端口/显存。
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

  # [4/6] 重启六个检测网关（8080-8085 分别对应 SQLi-Labs、DVNA、DVWA、Juice Shop、bWAPP、Vulnado）。
  # 在 WSL 命令前内联设置 GATEWAY_* 环境变量，覆盖 .local/detector.json 中的模式/检测器/阈值/模型 profile；
  # rules 模式下 model_profile 置空，不加载任何模型配置。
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

  # [5/6] 启动控制台后台进程（python -m dashboard.server，监听 127.0.0.1:8090）。
  # 先停止旧控制台；启动时临时设置 CONSOLE_PORT=8090，finally 中恢复用户原值，
  # 标准输出/错误分别重定向到 logs/dashboard.out.log 和 logs/dashboard.err.log。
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
  # 轮询控制台健康接口 15 次（每次超时 2 秒，失败间隔 1 秒）；失败则提示查看 logs/dashboard.err.log。
  $ready = $false
  for ($attempt = 0; $attempt -lt 15; $attempt++) {
    try {
      $null = Invoke-RestMethod -Uri "http://127.0.0.1:8090/api/campaign-live" -TimeoutSec 2
      $ready = $true
      break
    } catch { Start-Sleep -Seconds 1 }
  }
  if (-not $ready) { throw "控制台未能就绪；请查看 logs\dashboard.err.log。" }

  # [6/6] 全部就绪后打开控制台页面；关闭流程由启动批处理窗口管理。
  Write-Log "[6/6] 服务已就绪：http://127.0.0.1:8090。"
  Start-Process "http://127.0.0.1:8090"
  Write-Host "所有服务已就绪。关闭流程由启动批处理窗口管理。"
} catch {
  # 失败回滚：记录错误，并调用 stop-all.ps1 -Quiet 清理本次可能已启动的服务；
  # 回滚本身失败时只提示用户手动运行 stop-artex-advloop.bat。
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
