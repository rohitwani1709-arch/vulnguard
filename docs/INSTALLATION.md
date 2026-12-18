# Installation (Windows PowerShell; Linux/macOS use `source .venv/bin/activate`)
Requires Python 3.10+, Node.js 18+, VS Code, internet access.

## Backend
```powershell
cd backend
python -m venv .venv
.venv\Scripts\Activate.ps1      # if blocked: Set-ExecutionPolicy -Scope Process RemoteSigned
pip install -r requirements.txt
uvicorn app.main:app            # http://127.0.0.1:8000/docs ; the database is created on first scan
```
## Extension: install the prebuilt VSIX
VS Code: Extensions panel, `...` menu, **Install from VSIX...**, choose `vulnguard-ai-1.0.0.vsix`. Then open any npm project with the backend running.

## Extension: development
```powershell
cd vscode-extension; npm install; npm test      # open this folder in VS Code, press F5
```
## Rebuild the graph UI (output goes into the extension)
```powershell
cd graph-ui; npm install; npm test; npm run build
```
## Package the VSIX
```powershell
cd vscode-extension; npm install
npx @vscode/vsce package --allow-missing-repository --skip-license --no-dependencies
```
## Run all tests
`scripts\run-tests.ps1` (backend pytest, graph UI vitest, extension node tests).
## Docker (untested)
`docker compose up --build` serves the backend on 127.0.0.1:8000 with the database in a volume.
## Settings
`vulnguard.apiUrl` (machine scope). Environment: `VULNGUARD_DB`, `VULNGUARD_EPSS_HIGH` (see `.env.example`).
