// Pure logic, no VS Code imports, so it can be unit tested.
import { createHash } from 'crypto';

const KEEP = ['name', 'version', 'dev', 'link', 'dependencies', 'devDependencies',
  'optionalDependencies', 'peerDependencies', 'peerDependenciesMeta'];

/** Keep only what scanning needs. URLs, integrity hashes and scripts stay local. */
export function minimise(lock: any) {
  if (![2, 3].includes(lock?.lockfileVersion) || !lock.packages) {
    throw new Error('Only package-lock.json v2 and v3 are supported.');
  }
  const packages: Record<string, any> = {};
  for (const [key, entry] of Object.entries<any>(lock.packages)) {
    const out: any = {};
    for (const f of KEEP) if (entry[f] !== undefined) out[f] = entry[f];
    // Registry URLs are omitted; other sources are flagged so the backend skips them.
    if (entry.resolved && !/^https?:\/\//.test(entry.resolved)) out.resolved = 'non-registry';
    packages[key] = out;
  }
  return { lockfileVersion: lock.lockfileVersion as number, packages };
}

export function summarise(result: any): string {
  const count: Record<string, number> = {};
  for (const f of result.findings) count[f.priority] = (count[f.priority] ?? 0) + 1;
  const parts = Object.entries(count).map(([p, n]) => `${p}: ${n}`).join(', ');
  return `${result.status}: ${result.package_count} packages, ` +
    `${result.findings.length} findings${parts ? ` (${parts})` : ''}`;
}

/** P0/P1 findings in `next` that were not in `prev`. */
export function newUrgent(prev: any, next: any): any[] {
  const key = (f: any) => `${f.package}@${f.version}:${f.id}`;
  const seen = new Set((prev?.findings ?? []).map(key));
  return next.findings.filter((f: any) => ['P0', 'P1'].includes(f.priority) && !seen.has(key(f)));
}

export function isRootManifest(folderPath: string, filePath: string): boolean {
  const root = folderPath.replace(/\/$/, '');
  return filePath === `${root}/package.json` || filePath === `${root}/package-lock.json`;
}

/** Stable hash of the workspace id. The backend never receives a path or folder name as the key. */
export const projectKey = (folderUri: string) => createHash('sha256').update(folderUri).digest('hex');

export function diffSummary(d: any): string {
  const a = d.advisories;
  return `Fixed: ${a.fixed.length}, new: ${a.new.length}, still present: ${a.still_present.length}` +
    (d.incomplete ? ' (incomplete: some packages could not be checked)' : '');
}
