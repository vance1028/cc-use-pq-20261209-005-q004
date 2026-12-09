import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { compileWorkload, insertLoss, recordWorkload } from '../tests/fixtures/native-workload.js';
import { writeHotSwap } from '../tests/fixtures/buffered.js';

const root = await mkdtemp(join(tmpdir(), 'lensline-acceptance-'));
const store = join(root, 'archive');
const goodA = '1'.repeat(32);
const goodB = '2'.repeat(32);
const gap = '3'.repeat(32);
const swapPartial = '4'.repeat(32);
const swapFull = '5'.repeat(32);
const cli = (command, ...args) => JSON.parse(execFileSync(
  process.execPath, ['src/main.js', command, '--store', store, ...args], { encoding: 'utf8' },
));
const intake = input => [
  '--capture', input.capture, '--catalog', input.catalog, '--workload', input.workload,
];

try {
  const workload = await compileWorkload(root);
  const baseline = await recordWorkload(root, workload, 0, goodA);
  const candidate = await recordWorkload(root, workload, 1, goodB);
  const damaged = await recordWorkload(root, workload, 0, gap, insertLoss);
  assert.deepEqual(baseline.values, [108, 108]);
  assert.deepEqual(candidate.values, [116, 116]);

  const first = cli('ingest', ...intake(baseline));
  const second = cli('ingest', ...intake(candidate));
  const damagedResult = cli('ingest', ...intake(damaged));
  assert.equal(first.coverage.state, 'complete');
  assert.equal(second.coverage.state, 'complete');
  assert.equal(damagedResult.coverage.state, 'qualified');

  const retry = cli('ingest', ...intake(baseline));
  assert.equal(retry.reused, true);
  assert.equal(retry.digest, first.digest);
  const map = cli('read', '--session', goodA, '--view', 'mappings').items[0];
  assert.equal(BigInt(map.bias), baseline.events[0].bias);
  assert.equal(map.digest, workload.variants[0].digest);
  const calls = cli('read', '--session', goodA, '--view', 'calls').items;
  assert.equal(calls.length, 8);
  assert.equal(calls[1].resolution.symbol.name, 'calibrate');
  assert.equal(calls[1].parentSeq, calls[0].entrySeq);
  const children = calls.filter(call => call.parentSeq === calls[0].entrySeq);
  assert.equal(
    BigInt(calls[0].inclusiveNs) - BigInt(calls[0].exclusiveNs),
    children.reduce((total, call) => total + BigInt(call.inclusiveNs), 0n),
  );

  const validComparison = cli('compare', '--baseline', goodA, '--candidate', goodB);
  assert.deepEqual(validComparison.groups.map(group => group.status), ['comparable', 'comparable']);
  const qualifiedComparison = cli('compare', '--baseline', goodA, '--candidate', gap);
  assert.ok(qualifiedComparison.groups.every(group => group.status === 'evidence-limited'));
  const diagnoses = cli('read', '--session', gap, '--view', 'diagnostics').items;
  const partial = cli('read', '--session', gap, '--view', 'calls').items;
  assert.ok(diagnoses.some(row => row.code === 'reported-loss' && row.dropped === 3));
  assert.ok(partial.some(call => call.status === 'capture-loss' && call.inclusiveNs === null));
  assert.ok(partial.some(call => call.call === 20 && call.status === 'complete'));

  const broken = join(root, 'truncated.ctrc');
  await writeFile(broken, (await readFile(baseline.capture)).subarray(0, -5));
  const rejected = spawnSync(process.execPath, [
    'src/main.js', 'ingest', '--store', store, ...intake({ ...baseline, capture: broken }),
  ], { encoding: 'utf8' });
  assert.equal(rejected.status, 1);
  assert.equal(JSON.parse(rejected.stderr).code, 'TRUNCATED');
  assert.deepEqual(cli('list').sessions, [goodA, goodB, gap]);

  // Buffered hot-swap: two worker lanes flush late around a same-address
  // plugin swap; one lane's buffer arrives short first, then complete.
  const partialSwap = await writeHotSwap(root, baseline, candidate, swapPartial, { truncateLane2: true });
  const fullSwap = await writeHotSwap(root, baseline, candidate, swapFull);
  const partialReceipt = cli('ingest', ...intake(partialSwap));
  assert.equal(partialReceipt.coverage.state, 'qualified');
  const partialShow = cli('show', '--session', swapPartial);
  assert.equal(partialShow.counts.contested, 1);
  assert.equal(partialShow.counts.complete, 11);
  const swapDiagnostics = cli('read', '--session', swapPartial, '--view', 'diagnostics').items;
  assert.ok(swapDiagnostics.some(row => row.code === 'lane-incomplete' && row.lane === 2));
  const oldDigest = workload.variants[0].digest;
  const newDigest = workload.variants[1].digest;
  const partialOld = partialShow.metrics.find(row => row.artifact === oldDigest && row.symbol === 'collect_mean');
  assert.equal(partialOld.complete, 3);
  const rechecked = cli('verify', '--session', swapPartial, '--expect', partialReceipt.digest,
    '--capture', partialSwap.capture, '--catalog', partialSwap.catalog);
  assert.equal(rechecked.status, 'verified-replay');

  const fullReceipt = cli('ingest', ...intake(fullSwap));
  const fullShow = cli('show', '--session', swapFull);
  assert.equal(fullShow.counts.complete, 19);
  assert.equal(fullShow.counts.contested, 1);
  assert.equal(fullShow.metrics.find(row => row.artifact === oldDigest && row.symbol === 'calibrate').complete, 6);
  assert.equal(fullShow.metrics.find(row => row.artifact === newDigest && row.symbol === 'calibrate').complete, 6);
  const swapCalls = cli('read', '--session', swapFull, '--view', 'calls', '--limit', '50').items;
  const contested = swapCalls.find(row => row.resolution.status === 'contested');
  assert.deepEqual(contested.resolution.candidates.map(row => row.artifact), [oldDigest, newDigest]);
  const fenced = swapCalls.filter(row => row.call === 90 || row.call === 91);
  assert.equal(swapCalls.find(row => row.call === 90).resolution.artifact, oldDigest);
  assert.equal(swapCalls.find(row => row.call === 91).resolution.artifact, newDigest);
  assert.ok(fenced.every(row => row.status === 'complete'));
  assert.equal(cli('show', '--session', swapPartial).digest, partialReceipt.digest);

  process.stdout.write(JSON.stringify({
    versions: workload.variants.map(variant => variant.digest),
    symbols: validComparison.groups.map(group => group.symbol),
    observedMean: { baseline: baseline.values[0], candidate: candidate.values[0] },
    cleanCalls: first.counts.complete,
    partialCalls: damagedResult.counts.incomplete,
    recoveredCalls: partial.filter(call => call.status === 'complete' && call.epoch === 1).length,
    suppressedComparisons: qualifiedComparison.groups.length,
    retryDigestMatched: retry.digest === first.digest,
    truncatedRejected: JSON.parse(rejected.stderr).code,
    hotSwap: {
      partialComplete: partialShow.counts.complete,
      fullComplete: fullShow.counts.complete,
      contested: fullShow.counts.contested,
      laneShort: swapDiagnostics.find(row => row.code === 'lane-incomplete').received,
      credentialsRechecked: rechecked.status === 'verified-replay',
      partialDigestStable: cli('show', '--session', swapPartial).digest === partialReceipt.digest,
    },
  }) + '\n');
} finally {
  await rm(root, { recursive: true, force: true });
}
