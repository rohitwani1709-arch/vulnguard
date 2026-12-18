import * as vscode from 'vscode';
import { projectKey } from './core';

export const apiUrl = () => vscode.workspace.getConfiguration('vulnguard').get<string>('apiUrl')!.replace(/\/$/, '');

export async function fetchHistory(folderId: string): Promise<any[]> {
  const res = await fetch(`${apiUrl()}/api/projects/${projectKey(folderId)}/scans`, { signal: AbortSignal.timeout(10_000) });
  if (!res.ok) throw new Error(`Backend returned HTTP ${res.status}.`);
  return (await res.json()) as any[];
}

const leaf = (label: string, description = '', command?: vscode.Command) => {
  const item = new vscode.TreeItem(label);
  item.description = description;
  item.command = command;
  return item;
};

export class HistoryProvider implements vscode.TreeDataProvider<vscode.TreeItem> {
  private changed = new vscode.EventEmitter<void>();
  readonly onDidChangeTreeData = this.changed.event;
  refresh() { this.changed.fire(); }
  getTreeItem(item: vscode.TreeItem) { return item; }

  async getChildren(item?: any): Promise<vscode.TreeItem[]> {
    if (item) return item.children ?? [];
    const out: vscode.TreeItem[] = [];
    for (const folder of vscode.workspace.workspaceFolders ?? []) {
      const id = folder.uri.toString();
      let kids: vscode.TreeItem[];
      try {
        const scans = await fetchHistory(id);
        kids = scans.length ? scans.map((s, i) => leaf(`#${s.id} ${s.status}`,
          `${new Date(s.started_at).toLocaleString()} · ${s.vulnerability_count} findings`,
          i === 0 ? undefined : { command: 'vulnguard.compareWith', title: 'Compare with latest', arguments: [id, s.id] }))
          : [leaf('No scans yet')];
      } catch {
        kids = [leaf('History unavailable (backend not reachable)')];
      }
      const node: any = new vscode.TreeItem(folder.name, vscode.TreeItemCollapsibleState.Expanded);
      node.children = kids;
      out.push(node);
    }
    return out;
  }
}
