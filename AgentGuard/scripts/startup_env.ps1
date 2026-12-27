# Run locally in the PowerShell that will start the execution host.
# This file contains variable names and public target metadata only.
# It does not connect to the DB, run Docker, or start a model experiment.
[CmdletBinding()]
param([switch]$ModelOnly)
$ErrorActionPreference = 'Stop'
$taskRoot = Split-Path -Parent $PSScriptRoot

function Set-ProcessSecretFromHiddenInput {
    param([string]$Name, [string]$Prompt, [switch]$DatabasePassword)
    $taskSecure = Read-Host -Prompt $Prompt -AsSecureString
    $taskPointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($taskSecure)
    try {
        $taskPlain = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($taskPointer)
        if ([string]::IsNullOrWhiteSpace($taskPlain) -or $taskPlain.Contains("`n") -or $taskPlain.Contains("`r") -or $taskPlain.Contains([char]0)) {
            throw 'Invalid hidden input; value deliberately omitted'
        }
        if ($taskPlain.Length -gt 8192 -or (-not $DatabasePassword -and $taskPlain -match '[^\x21-\x7e]')) {
            throw 'Invalid hidden input length or API-key character; value deliberately omitted'
        }
        if ($DatabasePassword) {
            $taskEncoded = [Uri]::EscapeDataString($taskPlain)
            $taskDsn = 'postgresql://agprobe:' + $taskEncoded + '@127.0.0.1:55432/agentguard_probe'
            # These are the actual host and isolated-test names, not new aliases.
            foreach ($taskName in @('AGENTGUARD_MEMORY_DSN','AGENTGUARD_CHECKPOINT_DSN','AGENTGUARD_PROBE_DSN')) {
                [Environment]::SetEnvironmentVariable($taskName, $taskDsn, 'Process')
            }
        } else {
            [Environment]::SetEnvironmentVariable($Name, $taskPlain, 'Process')
        }
    } finally {
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($taskPointer)
        $taskPlain = $null; $taskEncoded = $null; $taskDsn = $null
        $taskSecure.Dispose()
    }
}

Set-ProcessSecretFromHiddenInput -Name DEEPSEEK_API_KEY -Prompt 'DEEPSEEK_API_KEY (hidden, process scope only)'
if (-not $ModelOnly) {
    Set-ProcessSecretFromHiddenInput -Name AGENTGUARD_PROBE_DSN -DatabasePassword -Prompt 'Password for agprobe at 127.0.0.1:55432/agentguard_probe (hidden)'
    $env:AGENTGUARD_PROBE_CONTAINER_ID = 'ee8ba68885b0001d7931c0084da763db823674103ca7612b05b72b3f9aa7204c'
    $env:AGENTGUARD_PROBE_ISOLATION = '1'
    $env:PGCONNECT_TIMEOUT = '5'
    $env:PGOPTIONS = '-c statement_timeout=15000 -c lock_timeout=5000'
}
# Only a non-secret resource path; weights are not loaded by the preflight.
$env:AGENTGUARD_EMBEDDING_MODEL_DIR = Join-Path $taskRoot '.agentguard-models\paraphrase-multilingual-MiniLM-L12-v2'
Push-Location $taskRoot
try {
    & (Join-Path $taskRoot '.venv-agent-full\Scripts\python.exe') -B -X utf8 (Join-Path $PSScriptRoot 'startup_preflight.py') --config data/v5_agent_host.codex.json --models data/v5_agent_models.example.json --check-child
    if ($LASTEXITCODE -ne 0) { throw 'Startup inspection failed; do not launch real experiments' }
} finally { Pop-Location }
Write-Host 'Variables exist only in this shell and its future children. An already-running host does not inherit them retroactively.'
Write-Host 'Run the preflight again from the actual execution host before any authorised real batch; no real batch was launched here.'
