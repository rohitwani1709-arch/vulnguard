$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
function Step($dir, $cmd) {
  Push-Location "$root\$dir"
  try { Invoke-Expression $cmd; if ($LASTEXITCODE -ne 0) { throw "$dir tests failed" } } finally { Pop-Location }
}
Step "backend" "python -m pytest"
Step "graph-ui" "npm install; npm test"
Step "vscode-extension" "npm install; npm test"
Write-Host "All test suites passed"
