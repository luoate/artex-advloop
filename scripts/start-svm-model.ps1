param(
  [Parameter(Mandatory = $true)][string]$ProjectRoot,
  [Parameter(Mandatory = $true)][string]$PythonPath,
  [Parameter(Mandatory = $true)][string]$ModelPath,
  [switch]$StopOnly
)

$ErrorActionPreference = "Stop"
$port = 8091
$healthUrl = "http://127.0.0.1:$port/health"
$logDir = Join-Path $ProjectRoot "logs"
$stdoutLog = Join-Path $logDir "svm-model.out.log"
$stderrLog = Join-Path $logDir "svm-model.err.log"

$listenerIds = @(
  Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue |
    Select-Object -ExpandProperty OwningProcess -Unique
)
foreach ($listenerId in $listenerIds) {
  $owner = Get-CimInstance Win32_Process -Filter "ProcessId = $listenerId"
  if (-not $owner -or $owner.CommandLine -notmatch "model_service\.server") {
    Write-Error "Port $port is occupied by another process; refusing to stop it."
    exit 1
  }
  Stop-Process -Id $listenerId -Force -ErrorAction SilentlyContinue
}
if ($listenerIds.Count -gt 0) { Start-Sleep -Seconds 1 }
if ($StopOnly) { exit 0 }

if (-not (Test-Path -LiteralPath $PythonPath -PathType Leaf)) {
  Write-Error "Model Python environment not found: $PythonPath"
  exit 1
}
if (-not (Test-Path -LiteralPath $ModelPath -PathType Leaf)) {
  Write-Error "SVM artifact not found: $ModelPath"
  exit 1
}
New-Item -ItemType Directory -Force -Path $logDir | Out-Null

$env:SQLI_SVM_MODEL_PATH = $ModelPath
$env:SQLI_SVM_HOST = "127.0.0.1"
$env:SQLI_SVM_PORT = "$port"
$env:SQLI_SVM_TORCH_THREADS = "4"

$service = Start-Process `
  -FilePath $PythonPath `
  -ArgumentList @("-m", "model_service.server") `
  -WorkingDirectory $ProjectRoot `
  -WindowStyle Hidden `
  -RedirectStandardOutput $stdoutLog `
  -RedirectStandardError $stderrLog `
  -PassThru

$deadline = (Get-Date).AddSeconds(180)
while ((Get-Date) -lt $deadline) {
  $service.Refresh()
  if ($service.HasExited) {
    Get-Content -LiteralPath $stderrLog -Tail 20 -ErrorAction SilentlyContinue
    Write-Error "SVM model service exited before becoming ready."
    exit 1
  }
  try {
    $health = Invoke-RestMethod -Uri $healthUrl -TimeoutSec 3
    if ($health.ready -and $health.model_version -eq "distilbert-svm-samples-black-white-seed42-v1") {
      Write-Output "SVM model service ready at $healthUrl"
      exit 0
    }
  } catch {
    Start-Sleep -Seconds 2
  }
}

Stop-Process -Id $service.Id -Force -ErrorAction SilentlyContinue
Get-Content -LiteralPath $stderrLog -Tail 20 -ErrorAction SilentlyContinue
Write-Error "Timed out waiting for the SVM model service."
exit 1
