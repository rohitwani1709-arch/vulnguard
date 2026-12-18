import * as vscode from 'vscode';

export interface State { name: string; status: string; message?: string; result?: any }

function node(label: string, description = '', children?: vscode.TreeItem[], icon?: string, command?: vscode.Command) {
  const item: any = new vscode.TreeItem(label, children
    ? vscode.TreeItemCollapsibleState.Collapsed : vscode.TreeItemCollapsibleState.None);
  item.description = description;
  item.tooltip = `${label} ${description}`;
  item.children = children;
  if (icon) item.iconPath = new vscode.ThemeIcon(icon);
  if (command) item.command = command;
  return item as vscode.TreeItem;
}

function finding(f: any, folderId: string) {
  const icon = ['P0', 'P1'].includes(f.priority) ? 'error' : f.priority === 'P2' ? 'warning' : 'info';
  const paths = f.paths.map((p: string[]) => node(p.join(' → ')));
  return node(`${f.priority}  ${f.package}@${f.version}`, `${f.severity} · ${f.direct ? 'direct' : 'transitive'}`, [
    node('Advisory', f.id),
    node('Reason', f.priority_reason),
    node('CVSS', String(f.cvss ?? 'unknown')),
    node('EPSS', String(f.epss ?? 'unknown')),
    node('CISA KEV', f.kev === null ? 'unknown' : f.kev ? 'listed' : 'not listed'),
    node('Scope', f.scope),
    node('Fixed version', f.fixed_version ?? 'unknown'),
    node('Remediation', `${(f.remediation ?? []).length} option(s)`, (f.remediation ?? []).map((o: any) =>
      node(o.action === 'MANUAL' ? `Manual: ${o.reason}` : `${o.action.replace('_', ' ')} → ${o.to}${o.major_change ? ' (major)' : ''}`,
        o.parent ?? '', [node('Evidence', o.evidence ?? ''), ...(o.note ? [node('Note', o.note)] : [])], undefined,
        ['UPGRADE_DIRECT', 'UPDATE_LOCKFILE'].includes(o.action)
          ? { command: 'vulnguard.simulate', title: 'Simulate fix', arguments: [folderId, o.package, o.to] } : undefined))),
    node('Paths', `${f.path_count}${f.paths_truncated ? '+ (truncated)' : ''}`, paths),
  ], icon);
}

export class FindingsProvider implements vscode.TreeDataProvider<vscode.TreeItem> {
  readonly states = new Map<string, State>();
  private changed = new vscode.EventEmitter<void>();
  readonly onDidChangeTreeData = this.changed.event;

  set(id: string, state?: State) {
    if (state) this.states.set(id, state); else this.states.delete(id);
    this.changed.fire();
  }

  getTreeItem(item: vscode.TreeItem) { return item; }

  getChildren(item?: any): vscode.TreeItem[] {
    if (item) return item.children ?? [];
    if (!this.states.size) return [node('No npm project scanned')];
    return [...this.states.entries()].map(([id, s]) => {
      const r = s.result;
      const children = r ? [
        node('Packages', String(r.package_count)),
        ...r.findings.map((f: any) => finding(f, id)),
        ...r.unchecked.map((u: string) => node('Unchecked', u, undefined, 'question')),
        ...r.skipped.map((k: any) => node('Skipped', k.entry, undefined, 'question')),
        ...r.warnings.map((w: string) => node('Warning', w, undefined, 'warning')),
      ] : [node(s.message ?? 'Waiting for results')];
      const project = node(s.name, `${s.status}${r ? ` · ${r.findings.length} findings` : ''}`, children);
      project.collapsibleState = vscode.TreeItemCollapsibleState.Expanded;
      return project;
    });
  }
}
