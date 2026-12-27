# HexHunt one click install for Windows PowerShell.
# irm https://raw.githubusercontent.com/adhi404121/Hexhunt/main/install.ps1 | iex
$ErrorActionPreference = "Stop"
$Repo = "git+https://github.com/adhi404121/Hexhunt.git"
Write-Host "Installing HexHunt..."
if (Get-Command pipx -ErrorAction SilentlyContinue) {
    pipx install --force $Repo
} elseif (Get-Command python -ErrorAction SilentlyContinue) {
    python -m pip install --user --upgrade $Repo
} else {
    Write-Host "Python 3.10 or newer is required. Install Python first, then run this again."
    exit 1
}
hexhunt --version
Write-Host "Done. Try: hexhunt https://example.com --subdomain-map --screenshot report.png"
Write-Host "Live CVE feed: hexhunt --feed --keyword wordpress"
