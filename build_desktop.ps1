# Builds the CUSTOS desktop app into dist\CUSTOS\CUSTOS.exe
# Requires: backend\.venv with requirements installed (plus pywebview and pyinstaller), and Node.js.
$ErrorActionPreference = "Continue"  # native tools write progress to stderr; exit codes are checked instead
$root = $PSScriptRoot

Write-Host "1/2 Building the interface (static export)..."
Push-Location "$root\frontend"
npm run build:desktop
if ($LASTEXITCODE -ne 0) { throw "Frontend build failed" }
Pop-Location

Write-Host "2/2 Packaging the app..."
Push-Location "$root\backend"
& .\.venv\Scripts\python.exe -m PyInstaller desktop.py `
  --name CUSTOS --windowed --noconfirm --clean `
  --distpath "$root\dist" --workpath "$env:TEMP\custos-build" --specpath "$env:TEMP\custos-build" `
  --add-data "$root\frontend\out;web" `
  --collect-submodules app `
  --collect-submodules uvicorn `
  --collect-all langgraph `
  --collect-all langchain_core `
  --collect-data sklearn `
  --hidden-import webview.platforms.edgechromium
if ($LASTEXITCODE -ne 0) { throw "Packaging failed" }
Pop-Location

Write-Host "Done: $root\dist\CUSTOS\CUSTOS.exe"
