#!/usr/bin/env bash
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"

docker build -f "$DIR/Dockerfile.fs-mcp"    -t agentguard-realmcp-fs:0.6.2      "$DIR"
docker build -f "$DIR/Dockerfile.git-mcp"   -t agentguard-realmcp-git:vuln      "$DIR"
docker build -f "$DIR/Dockerfile.excel-mcp" -t agentguard-realmcp-excel:0.1.7   "$DIR"
docker build -f "$DIR/Dockerfile.node2-mcp" -t agentguard-realmcp-node2:vuln    "$DIR"
docker build -f "$DIR/Dockerfile.py-upg1"   -t agentguard-realmcp-py-upg1:vuln  "$DIR"
docker build -f "$DIR/Dockerfile.py-upg2"   -t agentguard-realmcp-py-upg2:vuln  "$DIR"

echo "All 6 CVE100 Docker images built successfully."
