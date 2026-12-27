$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot
python -X utf8 -m unittest discover -s tests -v
exit $LASTEXITCODE
