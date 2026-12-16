param(
  [string]$ProjectRoot = "",
  [string]$WslDistro = "",
  [int]$DockerProxyPort = 0,
  [switch]$SkipLabImages,
  [switch]$NoStart
)

$ErrorActionPreference = "Stop"
if (-not $ProjectRoot) { $ProjectRoot = Split-Path -Parent $PSScriptRoot }
$root = (Resolve-Path -LiteralPath $ProjectRoot).Path
$logDir = Join-Path $root "logs"
$logPath = Join-Path $logDir "deploy.log"
New-Item -ItemType Directory -Force -Path $logDir | Out-Null
if (-not $WslDistro) {
  if ($env:ARTEX_WSL_DISTRO) { $WslDistro = $env:ARTEX_WSL_DISTRO } else { $WslDistro = "DockerEngine" }
}
$script:LogPath = $logPath

function Write-Log([string]$Message) {
  $line = "[{0}] {1}" -f (Get-Date -Format "yyyy-MM-dd HH:mm:ss"), $Message
  Write-Host $line
  Add-Content -LiteralPath $script:LogPath -Value $line -Encoding UTF8
}

function Quote-Bash([string]$Value) {
  if ($Value.Contains("'")) { throw "路径包含不支持的单引号：$Value" }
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

function New-RandomSecret([int]$Length = 32) {
  $chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
  return (-join (1..$Length | ForEach-Object { $chars[(Get-Random -Maximum $chars.Length)] }))
}

function Write-TextUtf8NoBom([string]$Path, [string]$Text) {
  [System.IO.File]::WriteAllText($Path, $Text, (New-Object System.Text.UTF8Encoding($false)))
}

function Set-EnvValue([string]$Text, [string]$Key, [string]$Value) {
  $pattern = "(?m)^" + [regex]::Escape($Key) + "=.*$"
  if ($Text -match $pattern) {
    return [regex]::Replace($Text, $pattern, ($Key + "=" + $Value))
  }
  return $Text.TrimEnd() + "`n" + $Key + "=" + $Value + "`n"
}

try {
  Write-Log "开始部署 ARTEX 对抗迭代环境：$root"
  $wslRoot = Get-WslRoot
  $qWslRoot = Quote-Bash $wslRoot

  # [1/6] Python virtual environment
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

  # [2/6] Python dependencies
  Write-Log "[2/6] 安装 Python 依赖..."
  Push-Location $root
  try {
    & $venvPython -m pip install --disable-pip-version-check -q -e ".[dev]"
    if ($LASTEXITCODE -ne 0) { throw "安装 Python 依赖失败；请检查网络或 pip 源。" }
  } finally {
    Pop-Location
  }

  # [3/6] Environment files
  Write-Log "[3/6] 准备环境配置..."
  $rootEnv = Join-Path $root ".env"
  if (-not (Test-Path -LiteralPath $rootEnv)) {
    Copy-Item -LiteralPath (Join-Path $root ".env.example") -Destination $rootEnv
    Write-Log "已从 .env.example 创建 .env。"
  }

  $artexDir = Join-Path $root "artex"
  $artexData = Join-Path $artexDir "data"
  New-Item -ItemType Directory -Force -Path $artexData | Out-Null
  $artexEnv = Join-Path $artexDir ".env"
  $artexTemplate = Join-Path $artexDir ".env.example"
  if (-not (Test-Path -LiteralPath $artexEnv)) {
    Copy-Item -LiteralPath $artexTemplate -Destination $artexEnv
    Write-Log "已从 artex/.env.example 创建 artex/.env。"
  }
  $content = Get-Content -LiteralPath $artexEnv -Raw
  $changed = $false
  if ($content -match "(?m)^POSTGRES_PASSWORD=(change-me-please)?\s*$") {
    $content = Set-EnvValue $content "POSTGRES_PASSWORD" (New-RandomSecret 32)
    $changed = $true
  }
  if ($content -match "(?m)^ARTEX_HOST_DATA_DIR=(/path/to/ARTEX/data)?\s*$") {
    $content = Set-EnvValue $content "ARTEX_HOST_DATA_DIR" ($wslRoot + "/artex/data")
    $changed = $true
  }
  if ($content -match "(?m)^ARTEX_GATEWAY_TOKEN=\s*$") {
    $content = Set-EnvValue $content "ARTEX_GATEWAY_TOKEN" (New-RandomSecret 32)
    $changed = $true
  }
  if ($content -match "(?m)^ARTEX_DOCKER_PROXY_TOKEN=\s*$") {
    $content = Set-EnvValue $content "ARTEX_DOCKER_PROXY_TOKEN" (New-RandomSecret 32)
    $changed = $true
  }
  if ($changed) {
    Write-TextUtf8NoBom $artexEnv $content
    Write-Log "已更新 artex/.env：随机密钥与 WSL 数据目录已写入。"
  }

  # [4/6] WSL distribution and Docker Engine
  Write-Log "[4/6] 检查 WSL 与 Docker..."
  $wslExe = (Get-Command wsl.exe -ErrorAction Stop).Source
  $rawDistros = & $wslExe -l -q 2>$null
  $distros = @($rawDistros | ForEach-Object { ($_ -replace "`0", "").Trim() } | Where-Object { $_ })
  if ($distros -notcontains $WslDistro) {
    throw "未找到 WSL 发行版 '$WslDistro'。请先安装带 Docker Engine 的 WSL 发行版，或设置环境变量 ARTEX_WSL_DISTRO 指定已有发行版。"
  }
  $previousErrorAction = $ErrorActionPreference
  $ErrorActionPreference = "Continue"
  & $wslExe -d $WslDistro -e bash -lc "docker info >/dev/null 2>&1" 2>$null
  $dockerOk = ($LASTEXITCODE -eq 0)
  if (-not $dockerOk) {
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
  if ($DockerProxyPort -gt 0) {
    Write-Log "配置 Docker 拉取代理端口 $DockerProxyPort..."
    & $wslExe -d $WslDistro -e bash -lc "cd $qWslRoot && bash scripts/setup-docker-proxy.sh $DockerProxyPort"
    if ($LASTEXITCODE -ne 0) { Write-Log "Docker 代理配置失败，继续尝试部署；镜像拉取可能较慢。" }
  }

  # [5/6] Lab images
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

  if ($NoStart) {
    Write-Log "部署准备完成（-NoStart 已跳过启动）。"
    exit 0
  }

  # [6/6] Start console, gateways, ARTEX and optional model service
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
  Write-Log "部署失败：$($_.Exception.Message)"
  exit 1
}
