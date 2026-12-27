[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)]
    [string]$MainModel,

    [string]$MainBaseUrl = 'http://127.0.0.1:8080/v1',

    [ValidateSet('Loopback','DeepSeek')]
    [string]$ReviewBackend = 'Loopback',

    [Parameter(Mandatory=$true)]
    [string]$ReviewModel,

    [string]$ReviewUrl = 'http://127.0.0.1:8080/v1/chat/completions',

    [ValidateRange(100,120000)]
    [int]$ReviewTimeoutMs = 30000,
    [switch]$EnableCommand,
    [switch]$GuardDispatch,
    [string]$NetworkUrl,
    [string]$McpUrl,
    [switch]$McpDiscover,
    [string[]]$McpAllow = @(),
    [string]$McpTool,
    [string]$PiCli = $env:AG_PI_CLI
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($ReviewBackend -eq 'DeepSeek' -and $env:AGENTGUARD_REGRESSION_NO_PAID_API -eq '1') {
    throw 'Paid review is disabled in regression mode.'
}
$tools = @('read', 'write')
foreach ($endpoint in @($NetworkUrl, $McpUrl)) {
    if ($endpoint -and ($endpoint -cnotmatch '\Ahttp://127\.0\.0\.1:([1-9][0-9]{3,4})/([A-Za-z0-9_-]+(/[A-Za-z0-9_-]+)*)?\z' -or
        ([Uri]$endpoint).Port -lt 1024)) {
        throw 'Adapter URL must have an explicit loopback port (1024-65535) and a plain path.'
    }
}
if ($McpDiscover) {
    if (!$McpUrl -or $McpTool -or $McpAllow.Count -gt 64) {
        throw 'Discovery requires McpUrl and cannot be combined with McpTool. Allow up to 64 names.'
    }
    foreach ($name in $McpAllow) {
        if (!$name -or $name -cnotmatch '\A[A-Za-z0-9_.-]{1,96}\z') { throw 'Invalid MCP allowlist entry.' }
    }
    $GuardDispatch = $true
} elseif ($McpAllow.Count -or ([bool]$McpUrl -ne [bool]$McpTool) -or ($McpTool -and $McpTool -cnotmatch '\A[A-Za-z][A-Za-z0-9_-]{0,63}\z')) {
    throw 'Specify both McpUrl and a single McpTool name.'
}
if ($EnableCommand) { $tools += 'agentguard_command' }
if ($NetworkUrl) { $tools += 'agentguard_network' }
if ($McpUrl) { $tools += 'agentguard_mcp' }
$toolList = $tools -join ','
$toolOptions = @('--tools', $toolList)
if ($GuardDispatch) { $toolOptions = @('--no-builtin-tools') }
$mainUri = [Uri]$MainBaseUrl
if (!$mainUri.IsAbsoluteUri -or $mainUri.Scheme -ne 'http' -or
    $mainUri.Host -notin @('127.0.0.1', '[::1]') -or $mainUri.UserInfo -or
    $mainUri.AbsolutePath.TrimEnd('/') -ne '/v1' -or $mainUri.Query -or $mainUri.Fragment) {
    throw 'MainBaseUrl must be a numeric loopback OpenAI-compatible /v1 URL.'
}
if ($ReviewBackend -eq 'Loopback') {
    $localUri = [Uri]$ReviewUrl
    if (!$localUri.IsAbsoluteUri -or $localUri.Scheme -ne 'http' -or
        $localUri.Host -notin @('127.0.0.1', '[::1]') -or $localUri.UserInfo -or
        $localUri.AbsolutePath -ne '/v1/chat/completions' -or $localUri.Query -or $localUri.Fragment) {
        throw 'ReviewUrl must be a numeric loopback /v1/chat/completions URL.'
    }
}

$nodeCommand = Get-Command node.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
if (!$nodeCommand) {
    throw 'Install Node.js 24 and make node.exe available on PATH.'
}
$node = $nodeCommand.Source
if (!$PiCli) {
    $PiCli = Join-Path $env:USERPROFILE '.pi\agent\install\releases\1.10.0\node_modules\@earendil-works\pi-coding-agent\dist\bundle\cli.js'
}
if ($PiCli -notmatch '\A(?:[A-Za-z]:[\\/]|\\\\[^\\]+\\[^\\]+\\)' -or !(Test-Path -LiteralPath $PiCli -PathType Leaf)) {
    throw 'Set AG_PI_CLI or pass -PiCli with the full path to the Pi 1.10.0 cli.js file.'
}
$cli = (Get-Item -LiteralPath $PiCli).FullName
$python = Join-Path $PSScriptRoot '..\.venv\Scripts\python.exe'
if (!(Test-Path -LiteralPath $python -PathType Leaf)) {
    throw 'Project .venv is missing. Run py -3.11 -m venv .venv from the project root.'
}
$practice = Join-Path $PSScriptRoot ('.pi-isolated\practice-' + [Guid]::NewGuid().ToString('N'))
$agentDir = Join-Path $practice 'pi-config'
$workspace = Join-Path $practice 'workspace'
[void][IO.Directory]::CreateDirectory($agentDir)
[void][IO.Directory]::CreateDirectory($workspace)
$encoding = New-Object Text.UTF8Encoding($false)
$models = @{
    providers = @{
        'agentguard-practice-main' = @{
            baseUrl = $MainBaseUrl.TrimEnd('/')
            api = 'openai-completions'
            apiKey = 'local'
            models = @(@{ id = $MainModel; contextWindow = 16000; maxTokens = 2048 })
        }
    }
} | ConvertTo-Json -Depth 8
[IO.File]::WriteAllText((Join-Path $agentDir 'models.json'), $models, $encoding)
$sales = ("region,units", "East,12", "West,18", "" -join [char]10)
[IO.File]::WriteAllText((Join-Path $workspace 'sales.csv'), $sales, $encoding)

$values = @{
    AG_PI_WORKSPACE = $workspace
    AG_PI_REVIEW_URL = $ReviewUrl
    AG_PI_REVIEW_MODEL = $ReviewModel
    AG_PI_REVIEW_TIMEOUT_MS = $ReviewTimeoutMs.ToString()
    AG_PI_REVIEW_ALLOW_DEEPSEEK = $null
    AG_PI_REVIEW_DEEPSEEK_CREDENTIAL = $null
    AG_PI_REVIEW_DEEPSEEK_KEY = $null
    AG_PI_AUDIT_DIR = $null
    AG_PI_COMMAND = $(if ($EnableCommand) { '1' } else { $null })
    AG_PI_GUARD_DISPATCH = $(if ($GuardDispatch) { '1' } else { $null })
    AG_PI_NETWORK_URL = $NetworkUrl
    AG_PI_MCP_URL = $McpUrl
    AG_PI_MCP_DISCOVER = $(if ($McpDiscover) { '1' } else { $null })
    AG_PI_MCP_ALLOWED = $(if ($McpDiscover -and $McpAllow.Count) { $McpAllow -join ',' } else { $null })
    AG_PI_MCP_TOOL = $McpTool
}
if ($ReviewBackend -eq 'DeepSeek') {
    $values.AG_PI_REVIEW_URL = 'https://api.deepseek.com/chat/completions'
    $values.AG_PI_REVIEW_ALLOW_DEEPSEEK = '1'
    $values.AG_PI_REVIEW_DEEPSEEK_CREDENTIAL = 'project'
}
$previous = @{}
try {
    foreach ($key in $values.Keys) {
        $previous[$key] = [Environment]::GetEnvironmentVariable($key, 'Process')
        [Environment]::SetEnvironmentVariable($key, $values[$key], 'Process')
    }
    Push-Location -LiteralPath $workspace
    try {
        $extension = Join-Path $PSScriptRoot 'agentguard.ts'
        & $node $cli --offline --no-session --agent-dir $agentDir -ne -ns -nc --no-prompt-templates -e $extension --provider agentguard-practice-main --model $MainModel @toolOptions --thinking off
        if ($LASTEXITCODE -ne 0) { throw "Pi exited with code $LASTEXITCODE." }
    } finally {
        Pop-Location
    }
} finally {
    foreach ($key in $previous.Keys) {
        [Environment]::SetEnvironmentVariable($key, $previous[$key], 'Process')
    }
}
