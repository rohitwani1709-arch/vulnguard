import { expect, test } from 'vitest';
import { buildView, ROOT, ScanResult } from './graph';

const f: any = { package: 'qs', version: '6.11.0', id: 'X', priority: 'P1',
  paths: [['qs@6.11.0'], ['express@4', 'qs@6.11.0'], ['express@4', 'body-parser@1', 'qs@6.11.0']] };
const result: ScanResult = { status: 'COMPLETE', findings: [f], edges: [
  [ROOT, 'express@4'], [ROOT, 'qs@6.11.0'], ['express@4', 'body-parser@1'],
  ['express@4', 'qs@6.11.0'], ['body-parser@1', 'qs@6.11.0'], ['express@4', 'cookie@1']] };

test('focus view keeps only the vulnerable paths and highlights the target', () => {
  const v = buildView(result, f, 'focus');
  expect(v.nodes.map(n => n.id).sort()).toEqual([ROOT, 'body-parser@1', 'express@4', 'qs@6.11.0']);
  expect(v.edges).toHaveLength(5);
  expect(v.edges.every(e => e.onPath)).toBe(true);
  const qs = v.nodes.find(n => n.id === 'qs@6.11.0')!;
  expect(qs).toMatchObject({ target: true, priority: 'P1', kind: 'direct' });
});
test('all view includes other packages; only path edges are highlighted', () => {
  const v = buildView(result, f, 'all');
  expect(v.nodes).toHaveLength(5);
  expect(v.edges.filter(e => !e.onPath)).toHaveLength(1);
  expect(v.nodes.find(n => n.id === 'cookie@1')!.kind).toBe('transitive');
});
