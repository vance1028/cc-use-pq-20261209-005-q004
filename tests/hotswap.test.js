import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { compileWorkload, recordWorkload } from './fixtures/native-workload.js';
import { writeHotSwap } from './fixtures/buffered.js';

const oldSession = 'aa'.repeat(16);
const newSession = 'bb'.repeat(16);
const partialSession = 'cc'.repeat(16);
const fullSession = 'dd'.repeat(16);

function args(root, entry, ...rest) {
  return ['src/main.js', entry, '--store', join(root, 'archive'), ...rest];
}

function invoke(root, entry, ...rest) {
  return JSON.parse(execFileSync(process.execPath, args(root, entry, ...rest), { encoding: 'utf8' }));
}

function intake(recorded) {
  return ['--capture', recorded.capture, '--catalog', recorded.catalog, '--workload', recorded.workload];
}

test('buffered hot-swap capture attributes generations, keeps contest, and re-checks credentials', async t => {
  const root = await mkdtemp(join(tmpdir(), 'lensline-hotswap-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const workload = await compileWorkload(root);
  const oldRun = await recordWorkload(root, workload, 0, oldSession);
  const newRun = await recordWorkload(root, workload, 1, newSession);
  const [oldDigest, newDigest] = workload.variants.map(variant => variant.digest);

  const partial = await writeHotSwap(root, oldRun, newRun, partialSession, { truncateLane2: true });
  const full = await writeHotSwap(root, oldRun, newRun, fullSession);

  // While lane 2's buffer is still short, the partial capture already seals.
  const partialReceipt = invoke(root, 'ingest', ...intake(partial));
  assert.equal(partialReceipt.coverage.state, 'qualified');
  assert.equal(partialReceipt.reused, false);
  const partialShow = invoke(root, 'show', '--session', partialSession);
  assert.equal(partialShow.evidence.version, 2);
  assert.deepEqual(partialShow.counts, {
    calls: 11, complete: 11, incomplete: 0, unresolved: 1, unresolvedComplete: 1, contested: 1,
  });
  const partialDiagnostics = invoke(root, 'read', '--session', partialSession, '--view', 'diagnostics').items;
  assert.ok(partialDiagnostics.some(row =>
    row.code === 'lane-incomplete' && row.lane === 2 && row.expected === 19 && row.received === 3));
  assert.ok(partialDiagnostics.some(row => row.code === 'contested' && row.lane === 3));
  const partialLanes = partialShow.lanes.map(row => [row.lane, row.expected, row.received]);
  assert.deepEqual(partialLanes, [[1, 19, 19], [2, 19, 3], [3, 2, 2]]);

  // Complete and reliably attributed calls stay viewable in the partial capture.
  const partialCalls = invoke(root, 'read', '--session', partialSession, '--view', 'calls', '--limit', '50').items;
  const oldCalls = partialCalls.filter(row => row.resolution.artifact === oldDigest);
  assert.equal(oldCalls.length, 9);
  assert.ok(oldCalls.every(row => row.status === 'complete' && row.inclusiveNs !== null));
  const partialMetrics = partialShow.metrics;
  const oldCollect = partialMetrics.find(row => row.symbol === 'collect_mean' && row.artifact === oldDigest);
  assert.equal(oldCollect.complete, 3);
  const newCollect = partialMetrics.find(row => row.symbol === 'collect_mean' && row.artifact === newDigest);
  assert.equal(newCollect.complete, 1);

  // The findings re-check later against the same credentials.
  const partialVerify = invoke(root, 'verify', '--session', partialSession,
    '--expect', partialReceipt.digest, '--capture', partial.capture, '--catalog', partial.catalog);
  assert.equal(partialVerify.status, 'verified-replay');

  // The completed buffers arrive as a new session; the partial one stays put.
  const fullReceipt = invoke(root, 'ingest', ...intake(full));
  assert.equal(fullReceipt.reused, false);
  const fullShow = invoke(root, 'show', '--session', fullSession);
  assert.deepEqual(fullShow.counts, {
    calls: 19, complete: 19, incomplete: 0, unresolved: 1, unresolvedComplete: 1, contested: 1,
  });
  const metric = (symbol, artifact) =>
    fullShow.metrics.find(row => row.symbol === symbol && row.artifact === artifact);
  assert.equal(metric('calibrate', oldDigest).complete, 6);
  assert.equal(metric('calibrate', newDigest).complete, 6);
  assert.equal(metric('collect_mean', oldDigest).complete, 3);
  assert.equal(metric('collect_mean', newDigest).complete, 3);
  assert.equal(fullShow.mappingCount, 2);

  const fullCalls = invoke(root, 'read', '--session', fullSession, '--view', 'calls', '--limit', '50').items;
  const fencedOld = fullCalls.find(row => row.call === 90);
  assert.equal(fencedOld.resolution.artifact, oldDigest);
  assert.equal(fencedOld.status, 'complete');
  const fencedNew = fullCalls.find(row => row.call === 91);
  assert.equal(fencedNew.resolution.artifact, newDigest);
  assert.equal(fencedNew.status, 'complete');
  const contested = fullCalls.find(row => row.call === 92);
  assert.equal(contested.resolution.status, 'contested');
  assert.deepEqual(
    contested.resolution.candidates.map(row => [row.artifact, row.symbol.name]),
    [[oldDigest, 'collect_mean'], [newDigest, 'collect_mean']],
  );
  assert.equal(contested.status, 'complete');
  assert.ok(fullCalls.every(row => Number.isInteger(row.laneSeq)));

  const fullVerify = invoke(root, 'verify', '--session', fullSession,
    '--expect', fullReceipt.digest, '--capture', full.capture, '--catalog', full.catalog);
  assert.equal(fullVerify.status, 'verified-replay');
  const partialAgain = invoke(root, 'show', '--session', partialSession);
  assert.equal(partialAgain.digest, partialReceipt.digest);
  assert.deepEqual(invoke(root, 'list').sessions.sort(), [fullSession, partialSession].sort());
});
