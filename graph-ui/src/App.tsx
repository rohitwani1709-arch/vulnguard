import { useEffect, useMemo, useState } from 'react';
import { Background, Controls, ReactFlow } from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import { buildView, fid, Finding, ScanResult } from './graph';

declare const acquireVsCodeApi: () => { postMessage(m: unknown): void };
const COLORS: Record<string, string> = { P0: '#d32f2f', P1: '#e64a19', P2: '#f9a825', UNKNOWN: '#9e9e9e', P3: '#fbc02d', P4: '#7cb342' };

export default function App() {
  const [result, setResult] = useState<ScanResult | null>(null);
  const [sel, setSel] = useState(0);
  const [mode, setMode] = useState<'focus' | 'all'>('focus');
  const [query, setQuery] = useState('');
  const [prio, setPrio] = useState('ALL');
  const [node, setNode] = useState<string | null>(null);

  useEffect(() => {
    const on = (e: MessageEvent) => { if (e.data?.type === 'scan') { setResult(e.data.result); setSel(0); setNode(null); } };
    window.addEventListener('message', on);
    acquireVsCodeApi().postMessage({ type: 'ready' });
    return () => window.removeEventListener('message', on);
  }, []);

  const list = useMemo(() => (result?.findings ?? []).filter(f =>
    (prio === 'ALL' || f.priority === prio) && fid(f).toLowerCase().includes(query.toLowerCase())), [result, prio, query]);
  const selected: Finding | null = list[Math.min(sel, list.length - 1)] ?? null;
  const view = useMemo(() => result ? buildView(result, selected, mode) : null, [result, selected, mode]);

  if (!result) return <p className="p-4">Waiting for scan results. Run "VulnGuard: Scan Current Project".</p>;
  const nodes = (view?.nodes ?? []).map(n => ({
    id: n.id, position: { x: n.x, y: n.y },
    data: { label: n.kind === 'root' ? 'Project' : `${n.id}  (${n.kind}${n.priority ? ', ' + n.priority : ''})` },
    style: { background: n.priority ? COLORS[n.priority] : 'var(--vscode-editorWidget-background)',
      color: n.priority ? '#fff' : 'var(--vscode-foreground)', width: 270, fontSize: 14, fontWeight: n.kind === 'root' ? 700 : 400,
      border: n.target ? '3px solid var(--vscode-focusBorder)' : n.kind === 'direct' ? '2px solid #4fc3f7' : '1px solid #888' } }));
  const edges = (view?.edges ?? []).map(e => ({ ...e, animated: e.onPath,
    style: { stroke: e.onPath ? '#e64a19' : '#888', strokeWidth: e.onPath ? 2.5 : 1 } }));
  const parents = node ? result.edges.filter(e => e[1] === node).map(e => e[0]) : [];
  const children = node ? result.edges.filter(e => e[0] === node).map(e => e[1]) : [];

  return (
    <div className="flex h-screen">
      <aside className="w-80 overflow-auto border-r border-gray-600 p-2 space-y-2">
        <div className="font-bold">{result.status} · {result.findings.length} findings</div>
        <input className="w-full" placeholder="Search package" value={query} onChange={e => setQuery(e.target.value)} />
        <select className="w-full" value={prio} onChange={e => setPrio(e.target.value)}>
          {['ALL', 'P0', 'P1', 'P2', 'UNKNOWN', 'P3', 'P4'].map(p => <option key={p}>{p}</option>)}
        </select>
        <select className="w-full" value={mode} onChange={e => setMode(e.target.value as 'focus' | 'all')}>
          <option value="focus">Focused view (selected finding)</option>
          <option value="all">Full graph (up to 400 nodes)</option>
        </select>
        {list.length === 0 && <p>No findings match.</p>}
        {list.map((f, i) => (
          <button key={f.id + fid(f)} onClick={() => { setSel(i); setNode(fid(f)); }}
            className="block w-full text-left p-1 border border-gray-600"
            style={{ outline: f === selected ? '2px solid var(--vscode-focusBorder)' : 'none' }}>
            <b style={{ color: COLORS[f.priority] }}>{f.priority}</b> {fid(f)}
            <div className="text-xs">{f.id} · {f.path_count}{f.paths_truncated ? '+' : ''} path(s)</div>
          </button>))}
        {selected && <div className="text-xs border-t border-gray-600 pt-2">
          <div>{selected.priority_reason}</div>
          <div>CVSS {selected.cvss ?? 'unknown'} · EPSS {selected.epss ?? 'unknown'} · KEV {selected.kev === null ? 'unknown' : selected.kev ? 'listed' : 'not listed'}</div>
          <div>Fixed version: {selected.fixed_version ?? 'unknown'}</div>
          {selected.paths_truncated && <div>Showing the first {selected.paths.length} paths only.</div>}
        </div>}
        {node && <div className="text-xs border-t border-gray-600 pt-2">
          <b>{node}</b>
          <div>Parents: {parents.join(', ') || 'none'}</div>
          <div>Children: {children.join(', ') || 'none'}</div>
        </div>}
      </aside>
      <main className="flex-1">
        {view?.tooLarge ? <p className="p-4">Graph too large to draw. Select a finding and use the focused view.</p> :
          <ReactFlow key={`${selected ? fid(selected) : ''}${mode}`} nodes={nodes} edges={edges} fitView
            onNodeClick={(_, n) => setNode(n.id)} nodesConnectable={false}>
            <Background /><Controls />
          </ReactFlow>}
      </main>
    </div>
  );
}
