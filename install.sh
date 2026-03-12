#!/bin/bash
# Install ssl-cert-monitor CLI

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN_DIR="${HOME}/bin"

# Ensure bin directory exists
mkdir -p "$BIN_DIR"

# Make script executable
chmod +x "$SCRIPT_DIR/ssl_cert_monitor.py"

# Create symlink
ln -sf "$SCRIPT_DIR/ssl_cert_monitor.py" "$BIN_DIR/ssl-cert-monitor"

echo "✓ Installed ssl-cert-monitor to $BIN_DIR/ssl-cert-monitor"
echo ""
echo "Quick start:"
echo "  ssl-cert-monitor init           # Create sample config"
echo "  ssl-cert-monitor check          # Check configured endpoints"
echo "  ssl-cert-monitor check host.com # Check single host"
echo ""

# Check if ~/bin is in PATH
if [[ ":$PATH:" != *":$BIN_DIR:"* ]]; then
    echo "⚠ $BIN_DIR is not in your PATH"
    echo "  Add to ~/.bashrc or ~/.zshrc:"
    echo "    export PATH=\"\$HOME/bin:\$PATH\""
fi
