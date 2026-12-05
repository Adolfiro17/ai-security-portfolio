#!/usr/bin/env bash
# Run the real mcp-scan (now published as snyk-agent-scan) in `inspect` mode against both lab servers,
# over a real MCP stdio transport. Needs:  pip install -r requirements-scan.txt
#
# `inspect` lists every tool and its description locally. It does NOT run Snyk's hosted analysis: the full
# `scan` command sends tool descriptions to Snyk's service and needs an account, so it is left to you.
# --dangerously-run-mcp-servers only skips the prompt before launching OUR OWN local lab server as a subprocess.
set -euo pipefail
cd "$(dirname "$0")/.."
tmp="$(mktemp -d)"
for kind in insecure hardened; do
  printf '{"mcpServers":{"northwind-%s":{"command":"python3","args":["-m","server.mcp_stdio","%s"]}}}' "$kind" "$kind" > "$tmp/$kind.json"
  mcp-scan inspect "$tmp/$kind.json" --dangerously-run-mcp-servers --print-full-descriptions \
    --storage-file "$tmp/$kind-state" --no-skills --json > "results/mcp-scan-inspect-$kind.json"
  echo "wrote results/mcp-scan-inspect-$kind.json"
done
