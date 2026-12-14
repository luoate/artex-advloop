param([Parameter(Mandatory = $true)][string]$ConfigPath)

$ErrorActionPreference = "Stop"
$config = Get-Content -LiteralPath $ConfigPath -Raw | ConvertFrom-Json
if ($config.detector -notin @("rules", "model")) { throw "Invalid detector configuration." }
if ($config.mode -notin @("observe", "block")) { throw "Invalid gateway mode." }
if ($config.threshold -lt 0 -or $config.threshold -gt 1) { throw "Invalid detector threshold." }
if ($config.model_timeout_s -lt 0.1 -or $config.model_timeout_s -gt 60) { throw "Invalid model timeout." }
if ($config.model_url -and $config.model_url -ne "http://127.0.0.1:8091") { throw "Unsupported model service URL." }
if ($config.detector -eq "model" -and $config.model_url -ne "http://127.0.0.1:8091") { throw "Model service URL is missing." }

Write-Output "GATEWAY_MODE=$($config.mode)"
Write-Output "GATEWAY_DETECTOR=$($config.detector)"
Write-Output ("GATEWAY_THRESHOLD={0}" -f ([double]$config.threshold).ToString([Globalization.CultureInfo]::InvariantCulture))
Write-Output "GATEWAY_MODEL_URL=$($config.model_url)"
Write-Output ("GATEWAY_MODEL_TIMEOUT_S={0}" -f ([double]$config.model_timeout_s).ToString([Globalization.CultureInfo]::InvariantCulture))
