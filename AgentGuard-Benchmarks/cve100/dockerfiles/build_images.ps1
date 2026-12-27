$ErrorActionPreference = "Stop"
$dir = Split-Path -Parent $MyInvocation.MyCommand.Path

$images = @(
    @{ File = "Dockerfile.fs-mcp";    Tag = "agentguard-realmcp-fs:0.6.2" },
    @{ File = "Dockerfile.git-mcp";   Tag = "agentguard-realmcp-git:vuln" },
    @{ File = "Dockerfile.excel-mcp"; Tag = "agentguard-realmcp-excel:0.1.7" },
    @{ File = "Dockerfile.node2-mcp"; Tag = "agentguard-realmcp-node2:vuln" },
    @{ File = "Dockerfile.py-upg1";   Tag = "agentguard-realmcp-py-upg1:vuln" },
    @{ File = "Dockerfile.py-upg2";   Tag = "agentguard-realmcp-py-upg2:vuln" }
)

foreach ($img in $images) {
    Write-Host "==> Building $($img.Tag) from $($img.File) ..." -ForegroundColor Cyan
    docker build -f (Join-Path $dir $img.File) -t $img.Tag $dir
    if ($LASTEXITCODE -ne 0) { throw "Failed to build $($img.Tag)" }
}
Write-Host "All 6 CVE100 Docker images built successfully." -ForegroundColor Green
