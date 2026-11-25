#!/usr/bin/env bash
# Launch the Playwright MCP server. In Claude Code cloud containers, use the
# preinstalled Chromium (no browser download, sandbox unavailable as root).
set -euo pipefail
readonly PW_MCP_VERSION="0.0.84"
readonly CLOUD_CHROMIUM="/opt/pw-browsers/chromium"
args=(--headless --isolated)
if [[ -x "$CLOUD_CHROMIUM" ]]; then
  args+=(--no-sandbox --executable-path "$CLOUD_CHROMIUM")
fi
exec npx -y "@playwright/mcp@${PW_MCP_VERSION}" "${args[@]}" "$@"
