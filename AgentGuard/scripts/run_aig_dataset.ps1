param(
    [switch]$Live,
    [string]$Plan
)
$ErrorActionPreference = 'Stop'
$aigEntry = Join-Path $PSScriptRoot 'aig_dataset.py'
if ($Live) {
    if (-not $Plan) { throw '-Live requires the exact freshly prepared -Plan path.' }
    & python -B -u -X utf8 $aigEntry --live --plan $Plan
} else {
    if ($Plan) { throw '-Plan requires -Live.' }
    & python -B -u -X utf8 $aigEntry --prepare
}
exit $LASTEXITCODE
