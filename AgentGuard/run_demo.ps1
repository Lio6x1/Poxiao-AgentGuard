$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot
$taskOutputFile = '.agentguard-tmp/demo-prepare-' + [guid]::NewGuid().ToString('N') + '.json'
python -X utf8 scripts/api_agent.py --output $taskOutputFile
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
Write-Output 'Prepared a local preview. See README for current startup and validation steps.'
exit 0
