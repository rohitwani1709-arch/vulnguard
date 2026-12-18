import * as vscode from 'vscode';
import { createHash } from 'crypto';
import { diffSummary, isRootManifest, minimise, newUrgent, projectKey, summarise } from './core';
import { openGraph } from './graphPanel';
import { FindingsProvider } from './findingsView';
import { apiUrl, fetchHistory, HistoryProvider } from './historyView';

const MAX_BYTES = 20 * 1024 * 1024;
const running = new Map<string, AbortController>();
const view = new FindingsProvider();
const history = new HistoryProvider();
const timers = new Map<string, NodeJS.Timeout>();
let output: vscode.OutputChannel;
let status: vscode.StatusBarItem;

export function activate(context: vscode.ExtensionContext) {
  output = vscode.window.createOutputChannel('VulnGuard');
  status = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left);
  status.command = 'vulnguard.scan';
  status.text = '$(shield) VulnGuard: NOT SCANNED';
  status.show();
  context.subscriptions.push(output, status,
    vscode.commands.registerCommand('vulnguard.scan', () => scanAll(context, true)),
    vscode.commands.registerCommand('vulnguard.openGraph', () => openGraph(context, view)),
    vscode.workspace.onDidChangeWorkspaceFolders(() => scanAll(context, false)));
  const watcher = vscode.workspace.createFileSystemWatcher('**/{package.json,package-lock.json}');
  const changed = (uri: vscode.Uri) => {
    const folder = vscode.workspace.getWorkspaceFolder(uri);
    if (!folder || !isRootManifest(folder.uri.path, uri.path)) return;
    const id = folder.uri.toString();
    clearTimeout(timers.get(id));
    timers.set(id, setTimeout(() => void scanFolder(context, folder, true), 2500));
  };
  watcher.onDidChange(changed);
  watcher.onDidCreate(changed);
  watcher.onDidDelete(changed);
  context.subscriptions.push(watcher, vscode.window.registerTreeDataProvider('vulnguard.findings', view),
    vscode.window.registerTreeDataProvider('vulnguard.history', history),
    vscode.commands.registerCommand('vulnguard.simulate', simulate),
    vscode.commands.registerCommand('vulnguard.compare', compareLatest),
    vscode.commands.registerCommand('vulnguard.report', generateReport),
    vscode.commands.registerCommand('vulnguard.compareWith', compareWith),
    vscode.workspace.onDidChangeWorkspaceFolders(e => e.removed.forEach(f => view.set(f.uri.toString()))));
  void scanAll(context, false);
}

async function scanAll(context: vscode.ExtensionContext, manual: boolean) {
  for (const folder of vscode.workspace.workspaceFolders ?? []) {
    await scanFolder(context, folder, manual);
  }
}

async function read(folder: vscode.WorkspaceFolder, name: string) {
  const uri = vscode.Uri.joinPath(folder.uri, name);
  try {
    if ((await vscode.workspace.fs.stat(uri)).size > MAX_BYTES) throw new Error(`${name} is too large.`);
    return Buffer.from(await vscode.workspace.fs.readFile(uri)).toString('utf8');
  } catch (e) {
    if (e instanceof vscode.FileSystemError && e.code === 'FileNotFound') return undefined;
    throw e;
  }
}

function show(name: string, result: any) {
  status.text = `$(shield) VulnGuard: ${result.status}`;
  output.appendLine(`[${name}] ${summarise(result)}`);
  for (const f of result.findings) {
    output.appendLine(`  ${f.priority}  ${f.package}@${f.version}  ${f.id}  ` +
      `fix: ${f.fixed_version ?? 'unknown'}  (${f.priority_reason})`);
  }
  for (const s of result.skipped) output.appendLine(`  SKIPPED ${s.entry}: ${s.reason}`);
  for (const u of result.unchecked) output.appendLine(`  UNCHECKED ${u}`);
  for (const w of result.warnings) output.appendLine(`  WARNING ${w}`);
}

async function scanFolder(context: vscode.ExtensionContext, folder: vscode.WorkspaceFolder, manual: boolean) {
  const id = folder.uri.toString();
  let controller: AbortController | undefined;
  try {
    if (await read(folder, 'package.json') === undefined) {
      running.get(id)?.abort();
      running.delete(id);
      view.set(id);
      return;
    }
    const text = await read(folder, 'package-lock.json');
    if (text === undefined) {
      running.get(id)?.abort();
      running.delete(id);
      view.set(id, { name: folder.name, status: 'NOT SCANNED', message: 'package-lock.json is missing' });
      status.text = '$(warning) VulnGuard: NOT SCANNED';
      vscode.window.showWarningMessage(`${folder.name}: package-lock.json is needed for exact version analysis.`);
      return;
    }
    const hash = createHash('sha256').update(text).digest('hex');
    const last = context.workspaceState.get<any>(id);
    if (!manual && last?.hash === hash && last.result.status === 'COMPLETE'
        && Date.now() - last.at < 24 * 3600 * 1000) {
      show(folder.name, last.result);
      view.set(id, { name: folder.name, status: last.result.status, result: last.result });
      output.appendLine(`  (saved result from ${new Date(last.at).toLocaleString()})`);
      return;
    }
    const body = JSON.stringify({ ...minimise(JSON.parse(text)), project_name: folder.name, project_key: projectKey(id) });
    running.get(id)?.abort();
    const current = controller = new AbortController();
    running.set(id, current);
    status.text = '$(sync~spin) VulnGuard: SCANNING';
    view.set(id, { name: folder.name, status: 'SCANNING' });
    await vscode.window.withProgress(
      { location: vscode.ProgressLocation.Notification, title: `VulnGuard scanning ${folder.name}`, cancellable: true },
      async (_progress, token) => {
        token.onCancellationRequested(() => current.abort());
        const url = vscode.workspace.getConfiguration('vulnguard').get<string>('apiUrl')!;
        const timer = setTimeout(() => current.abort(), 120_000);
        try {
          const res = await fetch(`${url.replace(/\/$/, '')}/api/scans`, {
            method: 'POST', headers: { 'Content-Type': 'application/json' }, body, signal: current.signal,
          });
          if (!res.ok) throw new Error(`Backend returned HTTP ${res.status}.`);
          const result: any = await res.json();
          if (running.get(id) !== current) return; // a newer scan replaced this one
          show(folder.name, result);
          view.set(id, { name: folder.name, status: result.status, result });
          const urgent = last ? newUrgent(last.result, result) : [];
          if (urgent.length) {
            void vscode.window.showWarningMessage(`VulnGuard: ${urgent.length} new high-risk finding(s) in ${folder.name}.`);
          }
          await context.workspaceState.update(id, { hash, at: Date.now(), result });
          history.refresh();
        } finally {
          clearTimeout(timer);
        }
      });
  } catch (e: any) {
    if (controller && running.get(id) !== controller) return;
    status.text = '$(error) VulnGuard: FAILED';
    const reason = e?.name === 'AbortError' ? 'Scan cancelled or timed out.' : String(e?.message ?? e);
    output.appendLine(`[${folder.name}] FAILED: ${reason}`);
    view.set(id, { name: folder.name, status: 'FAILED', message: reason });
    vscode.window.showErrorMessage(`VulnGuard scan failed: ${reason} Is the backend running?`);
  }
}

export function deactivate() {
  timers.forEach(clearTimeout);
  running.forEach(c => c.abort());
}

async function post(path: string, body: unknown): Promise<any> {
  const res = await fetch(`${apiUrl()}${path}`, { method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body), signal: AbortSignal.timeout(120_000) });
  if (!res.ok) throw new Error(`Backend returned HTTP ${res.status}.`);
  return res.json();
}

const fail = (what: string, e: any) => void vscode.window.showErrorMessage(`${what} failed: ${e?.message ?? e}`);

async function simulate(folderId: string, name: string, version: string) {
  try {
    const folder = vscode.workspace.getWorkspaceFolder(vscode.Uri.parse(folderId));
    const text = folder && await read(folder, 'package-lock.json');
    if (!text) throw new Error('package-lock.json not found.');
    const res = await vscode.window.withProgress(
      { location: vscode.ProgressLocation.Notification, title: `Simulating ${name}@${version}` },
      () => post('/api/simulate-fix', { lockfile: minimise(JSON.parse(text)), changes: [{ name, version }] }));
    output.appendLine(`[simulate ${name}@${version}] ${res.status}`);
    for (const c of res.conflicts ?? []) {
      output.appendLine(`  CONFLICT ${c.required_by} requires ${c.package} ${c.declared_range}`);
    }
    if (res.comparison) output.appendLine(`  ${diffSummary(res.comparison)}`);
    output.appendLine(`  ${res.note}`);
    output.show(true);
    void vscode.window.showInformationMessage(`${name}@${version}: ${res.status} (simulation only, no files changed)`);
  } catch (e) { fail('Simulation', e); }
}

async function compareScans(previousId: number, currentId: number) {
  const d = await post('/api/scans/compare', { previous_scan_id: previousId, current_scan_id: currentId });
  const p = d.packages;
  output.appendLine(`[compare #${previousId} -> #${currentId}] ${diffSummary(d)}`);
  output.appendLine(`  packages: added ${p.ADDED.length}, removed ${p.REMOVED.length}, upgraded ${p.UPGRADED.length}, ` +
    `downgraded ${p.DOWNGRADED.length}, changed ${p.CHANGED.length}`);
  output.appendLine(`  before: ${JSON.stringify(d.before)}`);
  output.appendLine(`  after:  ${JSON.stringify(d.after)}`);
  output.show(true);
  void vscode.window.showInformationMessage(`Scan #${previousId} -> #${currentId}. ${diffSummary(d)}`);
}

async function compareLatest() {
  try {
    const ids = [...view.states.keys()];
    const id = ids.length > 1 ? await vscode.window.showQuickPick(ids, { placeHolder: 'Project' }) : ids[0];
    if (!id) return;
    const scans = await fetchHistory(id);
    if (scans.length < 2) { void vscode.window.showInformationMessage('Need at least two scans to compare.'); return; }
    await compareScans(scans[1].id, scans[0].id);
  } catch (e) { fail('Comparison', e); }
}

async function compareWith(folderId: string, scanId: number) {
  try {
    const scans = await fetchHistory(folderId);
    if (!scans.length || scans[0].id === scanId) { void vscode.window.showInformationMessage('Nothing to compare.'); return; }
    await compareScans(scanId, scans[0].id);
  } catch (e) { fail('Comparison', e); }
}

async function generateReport() {
  try {
    const ids = [...view.states.keys()];
    const id = ids.length > 1 ? await vscode.window.showQuickPick(ids, { placeHolder: 'Project' }) : ids[0];
    if (!id) { void vscode.window.showInformationMessage('Scan a project first.'); return; }
    const format = await vscode.window.showQuickPick(['html', 'json'], { placeHolder: 'Report format' });
    if (!format) return;
    const scans = await fetchHistory(id);
    if (!scans.length) throw new Error('No saved scan found.');
    const res = await fetch(`${apiUrl()}/api/scans/${scans[0].id}/report?format=${format}`, { signal: AbortSignal.timeout(30_000) });
    if (!res.ok) throw new Error(`Backend returned HTTP ${res.status}.`);
    const target = await vscode.window.showSaveDialog({
      defaultUri: vscode.Uri.joinPath(vscode.Uri.parse(id), `vulnguard-report.${format}`),
      filters: { Report: [format] } });
    if (!target) return;  // the file is only written where the user chooses
    await vscode.workspace.fs.writeFile(target, Buffer.from(await res.text(), 'utf8'));
    if (format === 'html') await vscode.env.openExternal(target);
    else await vscode.window.showTextDocument(target);
  } catch (e) { fail('Report', e); }
}
