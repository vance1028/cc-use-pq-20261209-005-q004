import assert from 'node:assert/strict';
import { test } from 'node:test';
import { indexSymbols } from '../src/elf/image.js';
import { Replay } from '../src/replay/calls.js';
import { compareReports, projectMetrics } from '../src/report/metrics.js';

const first = '1'.repeat(64);
const second = '2'.repeat(64);
const bias = 0x700000000000n;

function image(symbols) {
  return { type: 'shared', ranges: [{ start: 0x20n, end: 0x100n }], symbols: indexSymbols(symbols) };
}

const standard = [
  { name: 'collect', start: 0x20n, end: 0x40n },
  { name: 'calibrate', start: 0x48n, end: 0x60n },
];

function artifacts(symbols = standard) {
  return new Map([
    [first, { digest: first, component: 'probe', size: 300, image: image(symbols) }],
    [second, { digest: second, component: 'probe', size: 400, image: image(symbols) }],
  ]);
}

const load = (instance = 1, artifact = first, base = bias) =>
  ({ kind: 'map', lane: 0, instance, bias: base, artifact });
const unmap = (instance = 1) => ({ kind: 'unmap', lane: 0, instance });
const begin = (call, address, lane = 1) => ({ kind: 'enter', call, lane, pc: bias + address });
const end = (call, lane = 1) => ({ kind: 'exit', call, lane });
const loss = (dropped, lane = 1) => ({ kind: 'loss', dropped, lane });

function run(operations, catalog = artifacts()) {
  const replay = new Replay(catalog);
  let lastNs = 0n;
  for (const [index, [time, event]] of operations.entries()) {
    lastNs = BigInt(time);
    replay.accept({ ...event, seq: index + 1, time: lastNs });
  }
  return {
    workload: 'reference',
    ...projectMetrics(replay.finish({
      session: '0f'.repeat(16), clock: 'monotonic-ns', events: operations.length, lastNs,
    })),
  };
}

test('overlapping time on separate lanes never reduces a call exclusive duration', () => {
  const result = run([
    [0, load()],
    [1, begin(10, 0x20n)],
    [2, begin(10, 0x48n, 2)],
    [4, begin(11, 0x48n)],
    [8, end(11)],
    [10, end(10, 2)],
    [13, end(10)],
    [14, unmap()],
  ]);
  assert.deepEqual(result.diagnostics, []);
  assert.deepEqual(result.calls.map(row => [row.lane, row.parentSeq, row.inclusiveNs, row.exclusiveNs]), [
    [1, null, '12', '8'],
    [2, null, '8', '8'],
    [1, 2, '4', '4'],
  ]);
  assert.deepEqual(
    result.metrics.map(row => [row.symbol, row.complete, row.inclusiveNs, row.exclusiveNs]),
    [['calibrate', 2, '12', '12'], ['collect', 1, '12', '8']],
  );
  assert.equal(result.mappings[0].unloadSeq, 8);
});

test('loss truncates only its lane and later evidence resumes in a fresh epoch', () => {
  const output = run([
    [0, load()],
    [1, begin(1, 0x20n)],
    [2, begin(1, 0x48n, 2)],
    [3, begin(2, 0x48n)],
    [4, loss(5)],
    [5, end(2)],
    [6, end(1, 2)],
    [7, begin(3, 0x20n)],
    [9, end(3)],
  ]);
  assert.deepEqual(output.calls.map(row => [row.status, row.epoch, row.inclusiveNs]), [
    ['capture-loss', 0, null],
    ['complete', 0, '4'],
    ['capture-loss', 0, null],
    ['complete', 1, '2'],
  ]);
  assert.equal(output.calls[3].parentSeq, null);
  assert.deepEqual(output.lanes, [
    { lane: 1, lossEpochs: 1, dropped: 5 },
    { lane: 2, lossEpochs: 0, dropped: 0 },
  ]);
  assert.deepEqual(output.diagnostics.map(row => row.code), ['reported-loss', 'orphan-exit']);
  assert.equal(output.coverage.state, 'qualified');
});

test('unload permits same-address replacement but invalidates open calls of the old generation', () => {
  const capture = run([
    [1, load()],
    [2, begin(1, 0x20n)],
    [3, unmap()],
    [3, load(2, second)],
    [4, begin(1, 0x20n)],
    [8, end(1)],
  ]);
  assert.deepEqual(capture.calls.map(row => [
    row.resolution.instance, row.resolution.artifact, row.status, row.inclusiveNs,
  ]), [
    [1, first, 'unloaded-during-call', null],
    [2, second, 'complete', '4'],
  ]);
  assert.deepEqual(capture.mappings.map(row => [row.instance, row.loadSeq, row.unloadSeq]), [
    [1, 1, 3],
    [2, 4, null],
  ]);
});

test('replay rejects active overlaps, reused mappings and missing artifacts', () => {
  assert.throws(() => run([[1, load()], [2, load(2, second)]]), { code: 'MAP_OVERLAP' });
  assert.throws(() => run([[1, load()], [2, unmap()], [3, load()]]), { code: 'MAP_REUSE' });
  assert.throws(() => run([[1, load(1, '7'.repeat(64))]]), { code: 'ARTIFACT_MISSING' });
  assert.throws(() => run([[1, unmap()]]), { code: 'MAP_UNKNOWN' });
  assert.throws(() => run([[1, load(1, first, (1n << 64n) - 40n)]]), { code: 'MAP_RANGE' });
});

test('mapped gaps, unmapped addresses and alias ranges remain distinct', () => {
  const result = run([
    [0, load()],
    [1, begin(1, 0x20n)], [2, end(1)],
    [3, begin(2, 0x40n)], [4, end(2)],
    [5, begin(3, 0x100n)], [6, end(3)],
  ], artifacts([...standard, { name: 'alias', start: 0x20n, end: 0x40n }]));
  assert.deepEqual(result.calls.map(row => row.resolution.status), ['ambiguous', 'no-symbol', 'unmapped']);
  assert.deepEqual(result.calls[0].resolution.candidates.map(row => row.name), ['alias', 'collect']);
  assert.equal(result.calls[1].resolution.offset, '0x40');
  assert.equal(result.calls[2].resolution.instance, undefined);
  assert.equal(result.counts.unresolvedComplete, 3);
  assert.deepEqual(result.metrics, []);
});

test('unmatched exits and open-at-seal records never acquire speculative elapsed times', () => {
  const output = run([
    [0, load()],
    [1, begin(1, 0x20n)],
    [2, begin(2, 0x48n)],
    [3, end(1)],
    [5, begin(3, 0x20n)],
    [6, begin(3, 0x48n)],
    [7, end(3, 4)],
  ]);
  assert.deepEqual(output.calls.map(row => row.status), [
    'broken-stack', 'broken-stack', 'broken-stack', 'open-at-seal',
  ]);
  assert.ok(output.calls.every(call => call.inclusiveNs === null && call.exclusiveNs === null));
  assert.deepEqual(output.diagnostics.map(row => row.code), [
    'mismatched-exit', 'duplicate-open-call', 'orphan-exit', 'open-at-seal',
  ]);
});

test('comparison uses exact signed rational means and same workload', () => {
  const left = run([[0, load()], [10, begin(1, 0x20n)], [22, end(1)]]);
  const right = run([
    [0, load(1, second)],
    [1, begin(1, 0x20n)], [6, end(1)],
    [10, begin(2, 0x20n)], [18, end(2)],
  ]);
  const grouped = compareReports(left, right).groups[0];
  assert.equal(grouped.status, 'comparable');
  assert.deepEqual(grouped.meanInclusiveDelta, { numeratorNs: '-11', denominator: '2' });
  assert.deepEqual(grouped.meanExclusiveDelta, grouped.meanInclusiveDelta);
  assert.throws(() => compareReports(left, { ...right, workload: 'different' }), {
    code: 'INCOMPARABLE_CONTEXT',
  });
});

test('comparison refuses ambiguous build identities and avoids false absence on loss', () => {
  const two = run([
    [0, load()], [1, begin(1, 0x20n)], [2, end(1)], [3, unmap()],
    [4, load(2, second)], [5, begin(1, 0x20n)], [6, end(1)],
  ]);
  const partial = run([[0, load()], [1, begin(1, 0x48n)], [2, loss(1)]]);
  const result = compareReports(two, partial).groups;
  assert.deepEqual(result.map(row => [row.symbol, row.status]), [
    ['calibrate', 'evidence-limited'],
    ['collect', 'ambiguous-identity'],
  ]);
  assert.ok(result.every(row => !Object.hasOwn(row, 'meanInclusiveDelta')));
});
