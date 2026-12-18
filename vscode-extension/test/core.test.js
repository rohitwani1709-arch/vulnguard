const test = require('node:test');
const assert = require('node:assert');
const { minimise, summarise, newUrgent, isRootManifest, projectKey, diffSummary } = require('../out/core');

test('strips URLs and scripts, flags git sources', () => {
  const out = minimise({ lockfileVersion: 3, packages: {
    'node_modules/a': { version: '1.0.0', resolved: 'https://private/a.tgz', integrity: 'x', scripts: {} },
    'node_modules/b': { version: '1.0.0', resolved: 'git+ssh://host/b' } } });
  assert.deepStrictEqual(out.packages['node_modules/a'], { version: '1.0.0' });
  assert.strictEqual(out.packages['node_modules/b'].resolved, 'non-registry');
});
test('rejects v1', () => assert.throws(() => minimise({ lockfileVersion: 1 })));
test('summary', () => assert.strictEqual(
  summarise({ status: 'PARTIAL', package_count: 3, findings: [{ priority: 'P1' }] }),
  'PARTIAL: 3 packages, 1 findings (P1: 1)'));
test('only new urgent findings', () => {
  const f = (id, priority) => ({ package: 'a', version: '1', id, priority });
  const out = newUrgent({ findings: [f('x', 'P1')] }, { findings: [f('x', 'P1'), f('y', 'P0'), f('z', 'P3')] });
  assert.deepStrictEqual(out.map(o => o.id), ['y']);
});
test('watches root manifests only', () => {
  assert.ok(isRootManifest('/p', '/p/package-lock.json'));
  assert.ok(!isRootManifest('/p', '/p/node_modules/a/package.json'));
});
test('project key is a sha256 hex, not a path', () => assert.match(projectKey('file:///r%3A/x'), /^[0-9a-f]{64}$/));
test('diff summary flags incomplete results', () => {
  const d = { advisories: { fixed: [1], new: [], still_present: [1, 2] }, incomplete: true };
  assert.match(diffSummary(d), /Fixed: 1, new: 0, still present: 2 \(incomplete/);
});
