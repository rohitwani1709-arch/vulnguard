import * as vscode from 'vscode';
import { randomBytes } from 'crypto';
import { FindingsProvider } from './findingsView';

let panel: vscode.WebviewPanel | undefined;

function latest(view: FindingsProvider) {
  return [...view.states.values()].find(s => s.result)?.result;
}

export function openGraph(context: vscode.ExtensionContext, view: FindingsProvider) {
  if (panel) { panel.reveal(); return; }
  const media = vscode.Uri.joinPath(context.extensionUri, 'media', 'graph');
  panel = vscode.window.createWebviewPanel('vulnguard.graph', 'VulnGuard Dependency Graph',
    vscode.ViewColumn.Beside, { enableScripts: true, retainContextWhenHidden: true, localResourceRoots: [media] });
  const web = panel.webview, nonce = randomBytes(16).toString('hex');
  const uri = (f: string) => web.asWebviewUri(vscode.Uri.joinPath(media, f));
  web.html = `<!doctype html><html><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src ${web.cspSource} 'unsafe-inline'; img-src ${web.cspSource} data:; font-src ${web.cspSource}; script-src 'nonce-${nonce}';">
<link rel="stylesheet" href="${uri('graph.css')}"></head><body><div id="root"></div>
<script type="module" nonce="${nonce}" src="${uri('graph.js')}"></script></body></html>`;
  const send = () => { const result = latest(view); if (result) void web.postMessage({ type: 'scan', result }); };
  const sub = view.onDidChangeTreeData(send);
  web.onDidReceiveMessage(m => { if (m?.type === 'ready') send(); });
  panel.onDidDispose(() => { sub.dispose(); panel = undefined; });
}
