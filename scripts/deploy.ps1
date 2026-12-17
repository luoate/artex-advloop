# ============================================================================
# ARTEX AdvLoop 一键部署脚本（Windows PowerShell）
# ----------------------------------------------------------------------------
# 用途：
#   在 Windows 宿主机上准备并部署 ARTEX 对抗迭代环境。主要流程包括：
#   1) 创建/复用项目 Python 虚拟环境（.venv）；
#   2) 安装项目及开发依赖（pip install -e ".[dev]"）；
#   3) 复制并补全根目录 .env 与 artex/.env（自动生成随机密钥、写入 WSL 数据目录）；
#   4) 检查 WSL 发行版（默认 DockerEngine，Docker 运行在 WSL 内而非 Windows Docker Desktop）
#      及其中的 Docker Engine 是否可用，必要时可选配置 Docker 拉取代理（如宿主 Clash/V2Ray 的 7897 端口）；
#   5) 通过 scripts/labs-docker.sh 构建六个靶场镜像（sqli-labs、dvna、dvwa、juice-shop、bwapp、vulnado）；
#   6) 调用 scripts/start-all.ps1 启动控制台、检测网关、ARTEX 及可选模型服务，并打开控制台页面。
#
# 参数：
#   -ProjectRoot       项目根目录；留空时取本脚本所在 scripts 目录的上一级。
#   -WslDistro         运行 Docker Engine 的 WSL 发行版；留空时读取环境变量 ADVLOOP_WSL_DISTRO，
#                      再读取项目 .env 中的 ADVLOOP_WSL_DISTRO，最后回退到 DockerEngine。
#   -DockerProxyPort   Docker 拉取代理端口；大于 0 时调用 setup-docker-proxy.sh 将 dockerd 指向宿主代理，
#                      常见值为 Clash/V2Ray 的 7897；0 表示不配置。
#   -SkipLabImages     跳过 [5/6] 靶场镜像构建（例如镜像已存在或只想准备环境）。
#   -NoStart           完成部署准备后不调用 start-all.ps1，直接以 0 退出。
#
# 依赖与环境：
#   Windows PowerShell、python 或 py 启动器（Python 3.11+）、wsl.exe 及指定发行版内的 Docker Engine；
#   需要可用的 pip 源和网络（构建镜像时可能还需 Docker 代理）。
#
# 副作用：
#   创建 .venv、.env、artex/.env 与 artex/data；更新 artex/.env 中的随机密码/令牌；
#   写入 logs/deploy.log；构建 Docker 镜像；默认还会启动各服务并打开 http://127.0.0.1:8090。
#   任意步骤抛出异常时记录日志并以退出码 1 结束。
# ============================================================================
param(
  [string]$ProjectRoot = "",
  [string]$WslDistro = "",
  [int]$DockerProxyPort = 0,
  [switch]$SkipLabImages,
  [switch]$NoStart
)

# 遇到任何原生命令失败或路径异常时立即终止，避免在半成品环境中继续执行。
$ErrorActionPreference = "Stop"
# 未指定项目根目录时，默认使用脚本所在目录（scripts）的上一级目录。
if (-not $ProjectRoot) { $ProjectRoot = Split-Path -Parent $PSScriptRoot }
# 解析为绝对路径，后续既要用于 Windows 文件操作，也要换算成 WSL 内的 /mnt/<盘符>/... 路径。
$root = (Resolve-Path -LiteralPath $ProjectRoot).Path
# 部署日志统一写入 <项目根>/logs/deploy.log，供失败排查。
$logDir = Join-Path $root "logs"
$logPath = Join-Path $logDir "deploy.log"
New-Item -ItemType Directory -Force -Path $logDir | Out-Null
# 读取项目 .env 中指定键的值；文件或键不存在时返回空串（与 Python project_config 的解析保持一致）。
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

# WSL 发行版优先级：显式参数 > 环境变量 ADVLOOP_WSL_DISTRO > .env 中的 ADVLOOP_WSL_DISTRO > 默认 DockerEngine。
if (-not $WslDistro) {
  if ($env:ADVLOOP_WSL_DISTRO) { $WslDistro = $env:ADVLOOP_WSL_DISTRO }
  else {
    $fromEnvFile = Get-DotEnvValue "ADVLOOP_WSL_DISTRO"
    if ($fromEnvFile) { $WslDistro = $fromEnvFile } else { $WslDistro = "DockerEngine" }
  }
}
$script:LogPath = $logPath

# 输出带时间戳的日志：同时写到控制台和 deploy.log，便于用户观察与事后排查。
function Write-Log([string]$Message) {
  $line = "[{0}] {1}" -f (Get-Date -Format "yyyy-MM-dd HH:mm:ss"), $Message
  Write-Host $line
  Add-Content -LiteralPath $script:LogPath -Value $line -Encoding UTF8
}

# 将参数安全地包装成 Bash 单引号字符串。
# 仅支持不含单引号的路径/参数；遇到单引号直接报错，防止命令注入或转义错乱。
function Quote-Bash([string]$Value) {
  if ($Value.Contains("'")) { throw "路径包含不支持的单引号：$Value" }
  return "'$Value'"
}

# 把 Windows 盘符绝对路径（如 C:\Users\...）映射为 WSL 内的 /mnt/c/Users/... 路径。
# WSL 的 /mnt/<drive> 由 DrvFs/9p 提供；脚本内调用 labs-docker.sh 等服务需要这个路径。
# 不支持 UNC 路径或相对路径，遇到时抛出异常。
function Get-WslRoot {
  if ($root.Length -lt 3 -or $root[1] -ne ':' -or $root[2] -notin @('\', '/')) {
    throw "项目路径不是受支持的 Windows 盘符路径：$root"
  }
  $drive = $root.Substring(0, 1).ToLowerInvariant()
  $relative = $root.Substring(3).Replace('\', '/')
  return "/mnt/$drive/$relative"
}

# 生成指定长度的随机字母数字串，用于 .env 中的默认弱口令/空令牌替换。
# 使用 Get-Random，长度默认 32；仅用于本地靶场环境初始化，不替代生产级密钥管理。
function New-RandomSecret([int]$Length = 32) {
  $chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
  return (-join (1..$Length | ForEach-Object { $chars[(Get-Random -Maximum $chars.Length)] }))
}

# 以无 BOM 的 UTF-8 写回文件。
# Docker Compose 读取 .env 时对 BOM 敏感，带 BOM 可能导致第一个变量名解析错误，因此手工写文件时显式指定 UTF8Encoding($false)。
function Write-TextUtf8NoBom([string]$Path, [string]$Text) {
  [System.IO.File]::WriteAllText($Path, $Text, (New-Object System.Text.UTF8Encoding($false)))
}

# 在 .env 文本中设置 KEY=VALUE：
# - 如果已存在同名键（行首匹配 KEY=...），整行替换为新的 KEY=VALUE；
# - 如果不存在，则去掉末尾空白后追加一行 KEY=VALUE 和换行符。
# 这里只处理整行赋值，保留其他配置和注释不变。
function Set-EnvValue([string]$Text, [string]$Key, [string]$Value) {
  $pattern = "(?m)^" + [regex]::Escape($Key) + "=.*$"
  if ($Text -match $pattern) {
    return [regex]::Replace($Text, $pattern, ($Key + "=" + $Value))
  }
  return $Text.TrimEnd() + "`n" + $Key + "=" + $Value + "`n"
}

# 主部署流程；任一步骤失败都会被 catch 捕获、写入日志并返回退出码 1。
try {
  Write-Log "开始部署 ARTEX 对抗迭代环境：$root"
  # 预先计算 WSL 路径并做 Bash 引号包装，供后续 WSL 命令复用。
  $wslRoot = Get-WslRoot
  $qWslRoot = Quote-Bash $wslRoot

  # [1/6] 准备 Python 虚拟环境。
  # 若 .venv\Scripts\python.exe 不存在，优先用 PATH 中的 python，否则用 Windows py 启动器创建；
  # 已有 .venv 则直接复用，不重复安装解释器。
  $venvPython = Join-Path $root ".venv\Scripts\python.exe"
  if (-not (Test-Path -LiteralPath $venvPython)) {
    Write-Log "[1/6] 创建 Python 虚拟环境..."
    $python = Get-Command python -ErrorAction SilentlyContinue
    if ($python) {
      & $python.Source -m venv (Join-Path $root ".venv")
    } else {
      $py = Get-Command py -ErrorAction SilentlyContinue
      if (-not $py) { throw "找不到 Python 3.11+，请先安装并加入 PATH。" }
      & $py.Source -3 -m venv (Join-Path $root ".venv")
    }
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $venvPython)) {
      throw "创建 .venv 失败。"
    }
  } else {
    Write-Log "[1/6] 复用已有 .venv。"
  }

  # [2/6] 安装 Python 依赖。
  # 以可编辑模式安装当前项目及 [dev] 开发依赖；切换到项目根目录确保 pyproject.toml 被找到，
  # 使用 try/finally 保证无论成功失败都恢复原工作目录。
  Write-Log "[2/6] 安装 Python 依赖..."
  Push-Location $root
  try {
    & $venvPython -m pip install --disable-pip-version-check -q -e ".[dev]"
    if ($LASTEXITCODE -ne 0) { throw "安装 Python 依赖失败；请检查网络或 pip 源。" }
  } finally {
    Pop-Location
  }

  # [3/6] 准备环境配置文件。
  # 根目录 .env 不存在时从 .env.example 复制；artex/.env 同样从模板复制，
  # 并自动替换模板中的占位密码/空令牌，避免直接使用默认弱凭据。
  Write-Log "[3/6] 准备环境配置..."
  $rootEnv = Join-Path $root ".env"
  if (-not (Test-Path -LiteralPath $rootEnv)) {
    Copy-Item -LiteralPath (Join-Path $root ".env.example") -Destination $rootEnv
    Write-Log "已从 .env.example 创建 .env。"
  }

  # 若项目 .env 尚未配置模型路径，且相邻 webdetect 项目存在，则写入带 {root} 占位符的路径
  # （{root} 由模型运行时按当前机器解析，不使用硬编码绝对路径）。
  $envText = Get-Content -LiteralPath $rootEnv -Raw -Encoding UTF8
  $parentDir = Split-Path -Parent $root
  $externalPython = Join-Path $parentDir "webdetect\Final-project-SQL-injection-pipeline\.eval_venv\Scripts\python.exe"
  $externalModel = Join-Path $parentDir "webdetect\Final-project-SQL-injection-pipeline\release_assets_retrained\svm\main_svm_seed42.pkl"
  if ((Test-Path -LiteralPath $externalPython) -and (Test-Path -LiteralPath $externalModel)) {
    $envChanged = $false
    if ($envText -notmatch "(?m)^SQLI_SVM_PYTHON=\S+") {
      $envText = Set-EnvValue $envText "SQLI_SVM_PYTHON" "{root}/../webdetect/Final-project-SQL-injection-pipeline/.eval_venv/Scripts/python.exe"
      $envChanged = $true
    }
    if ($envText -notmatch "(?m)^SQLI_SVM_MODEL_PATH=\S+") {
      $envText = Set-EnvValue $envText "SQLI_SVM_MODEL_PATH" "{root}/../webdetect/Final-project-SQL-injection-pipeline/release_assets_retrained/svm/main_svm_seed42.pkl"
      $envChanged = $true
    }
    if ($envChanged) {
      Write-TextUtf8NoBom $rootEnv $envText
      Write-Log "已在 .env 中写入 DistilBERT-SVM 模型运行时路径。"
    }
  }

  # artex/data 作为 ARTEX 的宿主机数据目录挂载点；先确保目录存在。
  $artexDir = Join-Path $root "artex"
  $artexData = Join-Path $artexDir "data"
  New-Item -ItemType Directory -Force -Path $artexData | Out-Null
  $artexEnv = Join-Path $artexDir ".env"
  $artexTemplate = Join-Path $artexDir ".env.example"
  if (-not (Test-Path -LiteralPath $artexEnv)) {
    Copy-Item -LiteralPath $artexTemplate -Destination $artexEnv
    Write-Log "已从 artex/.env.example 创建 artex/.env。"
  }
  # 读取 artex/.env 原文，逐项检查是否为模板默认值或空值，只修补需要初始化/强化的项。
  $content = Get-Content -LiteralPath $artexEnv -Raw
  $changed = $false
  # PostgreSQL 密码：若仍为模板占位 change-me-please 或空，则生成 32 位随机密码。
  if ($content -match "(?m)^POSTGRES_PASSWORD=(change-me-please)?\s*$") {
    $content = Set-EnvValue $content "POSTGRES_PASSWORD" (New-RandomSecret 32)
    $changed = $true
  }
  # ARTEX 宿主机数据目录：若仍为 /path/to/ARTEX/data 或空，则写入当前项目的 WSL 路径。
  if ($content -match "(?m)^ARTEX_HOST_DATA_DIR=(/path/to/ARTEX/data)?\s*$") {
    $content = Set-EnvValue $content "ARTEX_HOST_DATA_DIR" ($wslRoot + "/artex/data")
    $changed = $true
  }
  # 网关访问令牌：为空时生成 32 位随机令牌。
  if ($content -match "(?m)^ARTEX_GATEWAY_TOKEN=\s*$") {
    $content = Set-EnvValue $content "ARTEX_GATEWAY_TOKEN" (New-RandomSecret 32)
    $changed = $true
  }
  # Docker 代理令牌：为空时生成 32 位随机令牌。
  if ($content -match "(?m)^ARTEX_DOCKER_PROXY_TOKEN=\s*$") {
    $content = Set-EnvValue $content "ARTEX_DOCKER_PROXY_TOKEN" (New-RandomSecret 32)
    $changed = $true
  }
  if ($changed) {
    Write-TextUtf8NoBom $artexEnv $content
    Write-Log "已更新 artex/.env：随机密钥与 WSL 数据目录已写入。"
  }

  # 配置自检：打印 .env、模型配置、目录、WSL/Docker 与端口状态；有 error 时提示但不中断部署。
  Write-Log "运行配置自检..."
  Push-Location $root
  try {
    $checkOutput = & $venvPython -X utf8 -m project_config check --root $root 2>&1
    $checkCode = $LASTEXITCODE
  } finally {
    Pop-Location
  }
  foreach ($line in $checkOutput) { Write-Log ([string]$line) }
  if ($checkCode -ne 0) { Write-Log "配置自检发现错误，请检查上方输出。" }

  # [4/6] 检查 WSL 发行版与 Docker Engine。
  # 先列出发行版，确认用户指定的 WSL 发行版（默认 DockerEngine）存在；
  # 再在 WSL 内执行 docker info，若失败尝试 sudo -n service docker start 启动一次。
  Write-Log "[4/6] 检查 WSL 与 Docker..."
  # wsl.exe -l -q 的输出可能带 UTF-16 NUL 字符和空白，这里清理后再做包含判断。
  $wslExe = (Get-Command wsl.exe -ErrorAction Stop).Source
  $rawDistros = & $wslExe -l -q 2>$null
  $distros = @($rawDistros | ForEach-Object { ($_ -replace "`0", "").Trim() } | Where-Object { $_ })
  if ($distros -notcontains $WslDistro) {
    throw "未找到 WSL 发行版 '$WslDistro'。请先安装带 Docker Engine 的 WSL 发行版，或设置环境变量 ADVLOOP_WSL_DISTRO（或写入 .env）指定已有发行版。"
  }
  # 检查阶段需要根据原生命令退出码分支，因此临时把 ErrorActionPreference 设为 Continue，
  # 避免 wsl/docker 向 stderr 输出信息时被 PowerShell 当成终止错误；结束后恢复原设置。
  $previousErrorAction = $ErrorActionPreference
  $ErrorActionPreference = "Continue"
  & $wslExe -d $WslDistro -e bash -lc "docker info >/dev/null 2>&1" 2>$null
  $dockerOk = ($LASTEXITCODE -eq 0)
  if (-not $dockerOk) {
    # Docker 守护进程未运行时，尝试在 WSL 内以无交互 sudo 启动系统服务，等待 3 秒后复检。
    Write-Log "Docker 未运行，尝试在 WSL 内启动 docker..."
    & $wslExe -d $WslDistro -e bash -lc "sudo -n service docker start >/dev/null 2>&1 || true" 2>$null
    Start-Sleep -Seconds 3
    & $wslExe -d $WslDistro -e bash -lc "docker info >/dev/null 2>&1" 2>$null
    $dockerOk = ($LASTEXITCODE -eq 0)
  }
  $ErrorActionPreference = $previousErrorAction
  if (-not $dockerOk) {
    throw "WSL 发行版 '$WslDistro' 中 Docker 不可用；请先安装并启动 Docker Engine 后再运行部署脚本。"
  }
  # 可选：配置 dockerd 的 HTTP/HTTPS 代理（例如宿主代理 7897），用于解决 Docker Hub 拉取限速/不可达。
  # 代理配置失败不致命，只记录警告并继续部署；后续镜像拉取可能变慢或失败。
  if ($DockerProxyPort -gt 0) {
    Write-Log "配置 Docker 拉取代理端口 $DockerProxyPort..."
    & $wslExe -d $WslDistro -e bash -lc "cd $qWslRoot && bash scripts/setup-docker-proxy.sh $DockerProxyPort"
    if ($LASTEXITCODE -ne 0) { Write-Log "Docker 代理配置失败，继续尝试部署；镜像拉取可能较慢。" }
  }

  # [5/6] 构建六个靶场镜像。
  # 所有靶场都位于 labs/<lab>/compose.yaml，统一由 scripts/labs-docker.sh <lab> build 调用 Docker Compose BuildKit 构建。
  # -SkipLabImages 可完全跳过此步；单个靶场构建失败会立即终止并提示检查代理/网络。
  if ($SkipLabImages) {
    Write-Log "[5/6] 已按要求跳过靶场镜像构建。"
  } else {
    Write-Log "[5/6] 构建六个靶场镜像（首次较慢）..."
    foreach ($lab in @("sqli-labs", "dvna", "dvwa", "juice-shop", "bwapp", "vulnado")) {
      Write-Log "构建靶场 $lab ..."
      & $wslExe -d $WslDistro -e bash -lc "cd $qWslRoot && bash scripts/labs-docker.sh $lab build"
      if ($LASTEXITCODE -ne 0) {
        throw "靶场 $lab 镜像构建失败；可检查 Docker 代理（-DockerProxyPort）或网络后重试。"
      }
    }
  }

  # -NoStart 时只完成前面准备与镜像构建，不启动任何后台服务。
  if ($NoStart) {
    Write-Log "部署准备完成（-NoStart 已跳过启动）。"
    exit 0
  }

  # [6/6] 启动控制台、检测网关、ARTEX 和可选模型服务。
  # 使用独立 powershell.exe 进程调用 start-all.ps1，传入统一的 ProjectRoot 和 WslDistro；
  # 成功后自动用默认浏览器打开 8090 控制台，失败时提示查看 logs\startup.log。
  Write-Log "[6/6] 启动控制台、检测网关与 ARTEX..."
  $startScript = Join-Path $root "scripts\start-all.ps1"
  & powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $startScript -ProjectRoot $root -WslDistro $WslDistro
  if ($LASTEXITCODE -ne 0) {
    throw "start-all.ps1 失败，退出码 $LASTEXITCODE；请查看 logs\startup.log。"
  }
  Write-Log "部署完成。控制台：http://127.0.0.1:8090 ；ARTEX：http://127.0.0.1:8787 。"
  Start-Process "http://127.0.0.1:8090"
  exit 0
} catch {
  # 顶层异常兜底：记录明确错误原因，返回非零退出码供批处理/调用方判断。
  Write-Log "部署失败：$($_.Exception.Message)"
  exit 1
}
