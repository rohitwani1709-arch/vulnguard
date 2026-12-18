export interface Finding {
  package: string; version: string; id: string; priority: string; severity: string; fixed_version: string | null;
  paths: string[][]; path_count: number; paths_truncated: boolean; direct: boolean; cvss: number | null;
  epss: number | null; kev: boolean | null; priority_reason: string;
}
export interface ScanResult { status: string; edges: [string, string][]; findings: Finding[]; }
export interface VNode { id: string; kind: 'root' | 'direct' | 'transitive'; priority?: string; target: boolean; x: number; y: number }
export interface VEdge { id: string; source: string; target: string; onPath: boolean }

export const ROOT = '<root>';
export const MAX_NODES = 400;
const RANK = ['P0', 'P1', 'P2', 'UNKNOWN', 'P3', 'P4'];
const SEP = '\t'; // package ids never contain tabs ('>' would clash with '<root>')
export const fid = (f: Finding) => `${f.package}@${f.version}`;

/** Focus mode shows only the bounded paths of one finding; "all" shows the full graph. */
export function buildView(result: ScanResult, selected: Finding | null, mode: 'focus' | 'all') {
  const onPath = new Set<string>();
  for (const p of selected?.paths ?? []) [ROOT, ...p].forEach((n, i, a) => i && onPath.add(`${a[i - 1]}${SEP}${n}`));
  let pairs: [string, string][] = result.edges;
  if (mode === 'focus' && selected) pairs = [...onPath].map(k => k.split(SEP) as [string, string]);
  const ids = new Set(pairs.flat());
  if (ids.size > MAX_NODES) return { nodes: [], edges: [], tooLarge: true };

  const worst = new Map<string, string>();
  for (const f of result.findings) {
    const cur = worst.get(fid(f));
    if (!cur || RANK.indexOf(f.priority) < RANK.indexOf(cur)) worst.set(fid(f), f.priority);
  }
  const direct = new Set(result.edges.filter(([a]) => a === ROOT).map(([, b]) => b));
  const out = new Map<string, string[]>();
  pairs.forEach(([a, b]) => out.set(a, [...(out.get(a) ?? []), b]));
  const depth = new Map([[ROOT, 0]]);
  for (const queue = [ROOT]; queue.length;) {
    const n = queue.shift()!;
    for (const c of out.get(n) ?? []) if (!depth.has(c)) { depth.set(c, depth.get(n)! + 1); queue.push(c); }
  }
  const rows = new Map<number, number>();
  const nodes: VNode[] = [...ids].filter(n => depth.has(n)).sort().map(id => {
    const d = depth.get(id)!, row = rows.get(d) ?? 0;
    rows.set(d, row + 1);
    return { id, kind: id === ROOT ? 'root' : direct.has(id) ? 'direct' : 'transitive',
      priority: worst.get(id), target: !!selected && id === fid(selected), x: d * 340, y: row * 80 };
  });
  const edges = pairs.map(([s, t]) => ({ id: `${s}${SEP}${t}`, source: s, target: t, onPath: onPath.has(`${s}${SEP}${t}`) }));
  return { nodes, edges, tooLarge: false };
}
