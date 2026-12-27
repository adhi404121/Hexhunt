#!/usr/bin/env bash
# HexHunt one click install for Linux and macOS.
# curl -fsSL https://raw.githubusercontent.com/adhi404121/Hexhunt/main/install.sh | bash
set -euo pipefail
REPO="git+https://github.com/adhi404121/Hexhunt.git"
echo "Installing HexHunt..."
if command -v pipx >/dev/null 2>&1; then
  pipx install --force "$REPO"
elif command -v python3 >/dev/null 2>&1; then
  python3 -m pip install --user --upgrade "$REPO" || python3 -m pip install --user --break-system-packages --upgrade "$REPO"
  export PATH="$HOME/.local/bin:$PATH"
else
  echo "Python 3.10 or newer is required. Install Python first, then run this again." >&2
  exit 1
fi
if command -v hexhunt >/dev/null 2>&1; then
  hexhunt --version
  echo "Done. Try: hexhunt https://example.com --subdomain-map --screenshot report.png"
  echo "Live CVE feed: hexhunt --feed --keyword wordpress"
else
  echo "Installed, but hexhunt is not on PATH yet. Open a new terminal or add ~/.local/bin to PATH."
fi
