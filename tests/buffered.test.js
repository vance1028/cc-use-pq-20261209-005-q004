import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { test } from 'node:test';
import { encodeCapture, readCapture } from '../src/capture/reader.js';
import { TAG_BYTES, frameTag, makeFrame, makeHeader, sha256 } from '../src/capture/wire.js';
import { indexSymbols } from '../src/elf/image.js';
import { Replay } from '../src/replay/calls.js';
import { projectMetrics } from '../src/report/metrics.js';

const session = 'e4'.repeat(16);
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

function artifacts() {
  return new Map([
    [first, { digest: first, component: 'probe', size: 300, image: image(standard) }],
    [second, { digest: second, component: 'probe', size: 400, image: image(standard) }],
  ]);
}

const load = (instance, artifact) => ({ kind: 'map', lane: 0, instance, bias, artifact });
const unmap = instance => ({ kind: 'unmap', lane: 0, instance });
const begin = (call, address, lane) => ({ kind: 'enter', call, lane, pc: bias + address });
const end = (call, lane) => ({ kind: 'exit', call, lane });
const loss = (dropped, lane) => ({ kind: 'loss', dropped, lane });
const fenceAfter = (sys, lane) => ({ kind: 'fenceAfter', lane, systemSeq: sys });
const fenceBefore = (sys, lane) => ({ kind: 'fenceBefore', lane, systemSeq: sys });
const expect = (lane, expected) => ({ kind: 'expect', lane: 0, subjectLane: lane, expected });

function runBuffered(operations, catalog = artifacts()) {
  const replay = new Replay(catalog, { version: 2 });
  const laneSeqs = new Map();
  let lastNs = 0n;
  for (const [index, [time, event]] of operations.entries()) {
    const lane = event.lane ?? 0;
    const laneSeq = (laneSeqs.get(lane) ?? 0) + 1;
    laneSeqs.set(lane, laneSeq);
    const tick = BigInt(time);
    if (tick > lastNs) lastNs = tick;
    replay.accept({ ...event, seq: index + 1, laneSeq, time: tick });
  }
  return {
    workload: 'reference',
    ...projectMetrics(replay.finish({
      session: '0f'.repeat(16), version: 2, clock: 'monotonic-ns', events: operations.length, lastNs,
    })),
  };
}

async function decode(chunks) {
  const record = [];
  const summary = await readCapture(chunks, {
    onHeader: header => record.push(header),
    onEvent: event => record.push(event),
  });
  return { summary, record };
}

function* chunksOf(bytes, size) {
  for (let i = 0; i < bytes.length; i += size) {
    yield bytes.subarray(i, i + size);
  }
}

function assemble(frames, version = 2) {
  const header = makeHeader(session, version);
  const transcript = createHash('sha256').update(header);
  let maxTime = 0n;
  let systemFrames = 0;
  for (const frame of frames) {
    transcript.update(frame);
    const time = frame.readBigUInt64LE(8);
    if (time > maxTime) maxTime = time;
    if (frame.readUInt16LE(16) === 0) systemFrames += 1;
  }
  const sealSeq = version === 2 ? systemFrames + 1 : frames.length + 1;
  const seal = makeFrame(
    { kind: 'seal', count: frames.length, digest: transcript.digest('hex'), time: maxTime },
    sealSeq,
  );
  return Buffer.concat([header, ...frames, seal]);
}

const bufferedEvents = [
  { kind: 'map', time: 100n, instance: 1, artifact: first, bias },
  { kind: 'enter', time: 250n, lane: 2, call: 2, pc: bias + 0x20n },
  { kind: 'exit', time: 260n, lane: 2, call: 2 },
  { kind: 'unmap', time: 200n, instance: 1 },
  { kind: 'map', time: 200n, instance: 2, artifact: second, bias },
  { kind: 'enter', time: 150n, lane: 1, call: 1, pc: bias + 0x20n },
  { kind: 'exit', time: 160n, lane: 1, call: 1 },
  { kind: 'fenceAfter', time: 260n, lane: 2, systemSeq: 3 },
  { kind: 'expect', time: 300n, subjectLane: 1, expected: 2 },
  { kind: 'expect', time: 300n, subjectLane: 2, expected: 3 },
];

test('buffered captures interleave lanes freely and keep per-lane order and arrival order', async () => {
  const bytes = encodeCapture(session, bufferedEvents, 2);
  const expected = [
    { session, version: 2, clock: 'monotonic-ns' },
    { ...bufferedEvents[0], lane: 0, seq: 1, laneSeq: 1 },
    { ...bufferedEvents[1], seq: 2, laneSeq: 1 },
    { ...bufferedEvents[2], seq: 3, laneSeq: 2 },
    { ...bufferedEvents[3], lane: 0, seq: 4, laneSeq: 2 },
    { ...bufferedEvents[4], lane: 0, seq: 5, laneSeq: 3 },
    { ...bufferedEvents[5], seq: 6, laneSeq: 1 },
    { ...bufferedEvents[6], seq: 7, laneSeq: 2 },
    { ...bufferedEvents[7], seq: 8, laneSeq: 3 },
    { ...bufferedEvents[8], lane: 0, seq: 9, laneSeq: 4 },
    { ...bufferedEvents[9], lane: 0, seq: 10, laneSeq: 5 },
  ];
  for (const count of [1, 13, 40, bytes.length]) {
    const result = await decode(chunksOf(bytes, count));
    assert.deepEqual(result.record, expected);
    assert.deepEqual(result.summary, {
      ...expected[0],
      events: bufferedEvents.length,
      lastNs: 300n,
      byteLength: bytes.length,
      captureSha256: sha256(bytes),
    });
  }
});

test('buffered reader enforces per-lane sequence and clock independently', async () => {
  const enter = seq => makeFrame({ kind: 'enter', time: 100n, lane: 1, call: 1, pc: 0x50n }, seq);
  const gap = assemble([enter(1), makeFrame({ kind: 'exit', time: 110n, lane: 1, call: 1 }, 3)]);
  await assert.rejects(decode([gap]), error => error.code === 'SEQUENCE' && error.details.lane === 1);
  const backward = assemble([
    enter(1),
    makeFrame({ kind: 'exit', time: 90n, lane: 1, call: 1 }, 2),
  ]);
  await assert.rejects(decode([backward]), error => error.code === 'CLOCK' && error.details.lane === 1);
  const otherLane = assemble([
    enter(1),
    makeFrame({ kind: 'enter', time: 95n, lane: 2, call: 2, pc: 0x50n }, 1),
    makeFrame({ kind: 'exit', time: 96n, lane: 2, call: 2 }, 2),
    makeFrame({ kind: 'exit', time: 120n, lane: 1, call: 1 }, 2),
  ]);
  assert.equal((await decode([otherLane])).summary.events, 4);
});

test('buffered-only frame kinds are rejected in single-sequence captures', async () => {
  const fence = makeFrame({ kind: 'fenceAfter', time: 100n, lane: 1, systemSeq: 1 }, 1);
  await assert.rejects(decode([assemble([fence], 1)]), { code: 'KIND' });
  const expectFrame = makeFrame({ kind: 'expect', time: 100n, subjectLane: 1, expected: 1 }, 1);
  await assert.rejects(decode([assemble([expectFrame], 1)]), { code: 'KIND' });
});

test('buffered writer numbers each lane and rejects lane clock reversal', async () => {
  assert.throws(() => encodeCapture(session, [
    { kind: 'enter', time: 100n, lane: 1, call: 1, pc: 0x50n },
    { kind: 'exit', time: 90n, lane: 1, call: 1 },
  ], 2), { code: 'CLOCK' });
  assert.throws(() => encodeCapture(session, [
    { kind: 'fenceAfter', time: 100n, lane: 0, systemSeq: 1 },
  ], 2), { code: 'LANE' });
  assert.throws(() => encodeCapture(session, [
    { kind: 'expect', time: 100n, lane: 3, subjectLane: 1, expected: 1 },
  ], 2), { code: 'LANE' });
  assert.throws(() => encodeCapture(session, [
    { kind: 'expect', time: 100n, subjectLane: 0, expected: 1 },
  ], 2), { code: 'ENCODE' });
  const zeroLane = makeFrame({ kind: 'expect', time: 100n, subjectLane: 1, expected: 1 }, 1);
  zeroLane.writeUInt16LE(0, 24);
  zeroLane.set(frameTag(zeroLane.subarray(0, -TAG_BYTES)), zeroLane.length - TAG_BYTES);
  await assert.rejects(decode([assemble([zeroLane])]), { code: 'PAYLOAD' });
  const bytes = encodeCapture(session, bufferedEvents, 2);
  bytes[bytes.length - 1] ^= 0x01;
  return assert.rejects(decode([bytes]), { code: 'FRAME_DIGEST' });
});

test('same-address swap attributes by tick and keeps the boundary call contested', () => {
  const result = runBuffered([
    [100, load(1, first)],
    [250, begin(2, 0x20n, 2)],
    [260, end(2, 2)],
    [200, unmap(1)],
    [200, load(2, second)],
    [150, begin(1, 0x20n, 1)],
    [160, end(1, 1)],
    [200, begin(3, 0x20n, 3)],
    [205, end(3, 3)],
  ]);
  const [replacement, original, boundary] = result.calls;
  assert.equal(original.resolution.artifact, first);
  assert.equal(original.resolution.instance, 1);
  assert.equal(original.inclusiveNs, '10');
  assert.equal(replacement.resolution.artifact, second);
  assert.equal(replacement.resolution.instance, 2);
  assert.equal(replacement.inclusiveNs, '10');
  assert.equal(boundary.resolution.status, 'contested');
  assert.equal(boundary.resolution.count, 2);
  assert.deepEqual(
    boundary.resolution.candidates.map(row => [row.instance, row.artifact, row.symbol.name]),
    [[1, first, 'collect'], [2, second, 'collect']],
  );
  assert.equal(boundary.status, 'complete');
  assert.equal(boundary.inclusiveNs, '5');
  assert.deepEqual(
    result.metrics.map(row => [row.artifact, row.symbol, row.complete, row.inclusiveNs]),
    [[first, 'collect', 1, '10'], [second, 'collect', 1, '10']],
  );
  assert.deepEqual(result.counts, {
    calls: 3, complete: 3, incomplete: 0, unresolved: 1, unresolvedComplete: 1, contested: 1,
  });
  assert.deepEqual(result.diagnostics.map(row => [row.code, row.seq, row.lane]), [['contested', 8, 3]]);
  assert.equal(result.coverage.state, 'qualified');
  assert.deepEqual(result.mappings.map(row => [row.instance, row.loadSeq, row.unloadSeq]), [
    [1, 1, 4],
    [2, 5, null],
  ]);
  assert.ok(result.calls.every(call => Number.isInteger(call.laneSeq)));
});

test('recorder fences settle boundary attribution in both directions', () => {
  const result = runBuffered([
    [100, load(1, first)],
    [200, unmap(1)],
    [200, load(2, second)],
    [200, begin(1, 0x20n, 1)],
    [200, end(1, 1)],
    [200, fenceBefore(2, 1)],
    [200, fenceAfter(3, 2)],
    [200, begin(2, 0x20n, 2)],
    [200, end(2, 2)],
  ]);
  assert.deepEqual(result.diagnostics, []);
  assert.equal(result.coverage.state, 'complete');
  assert.equal(result.calls[0].resolution.artifact, first);
  assert.equal(result.calls[1].resolution.artifact, second);
  assert.equal(result.counts.contested, 0);
  assert.throws(() => runBuffered([
    [100, load(1, first)],
    [100, fenceAfter(9, 1)],
  ]), { code: 'FENCE_REFERENCE' });
  assert.throws(() => runBuffered([
    [100, load(1, first)],
    [100, fenceBefore(2, 1)],
  ]), { code: 'FENCE_REFERENCE' });
});

test('unload evidence invalidates only calls not proven to exit before the unload', () => {
  const result = runBuffered([
    [100, load(1, first)],
    [200, unmap(1)],
    [200, load(2, second)],
    [150, begin(1, 0x20n, 1)],
    [250, end(1, 1)],
    [150, begin(2, 0x20n, 2)],
    [200, end(2, 2)],
    [150, begin(3, 0x20n, 3)],
    [199, end(3, 3)],
    [150, begin(4, 0x20n, 4)],
    [200, end(4, 4)],
    [200, fenceBefore(2, 4)],
  ]);
  assert.deepEqual(result.calls.map(row => [row.status, row.inclusiveNs]), [
    ['unloaded-during-call', null],
    ['unloaded-during-call', null],
    ['complete', '49'],
    ['complete', '50'],
  ]);
  assert.deepEqual(
    result.diagnostics.map(row => [row.code, row.seq, row.instance]),
    [
      ['unload-with-open-call', 2, 1],
      ['unload-with-open-call', 2, 1],
    ],
  );
  assert.equal(result.counts.complete, 2);
  assert.equal(result.counts.incomplete, 2);
});

test('open stacks at seal are unloaded-during-call only when their generation was unloaded', () => {
  const unloaded = runBuffered([
    [100, load(1, first)],
    [200, unmap(1)],
    [150, begin(1, 0x20n, 1)],
  ]);
  assert.equal(unloaded.calls[0].status, 'unloaded-during-call');
  assert.deepEqual(unloaded.diagnostics.map(row => row.code), ['unload-with-open-call']);
  const active = runBuffered([
    [100, load(1, first)],
    [150, begin(1, 0x20n, 1)],
  ]);
  assert.equal(active.calls[0].status, 'open-at-seal');
  assert.deepEqual(active.diagnostics.map(row => row.code), ['open-at-seal']);
});

test('lane expectations expose short or missing buffers without hiding complete calls', () => {
  const result = runBuffered([
    [100, load(1, first)],
    [150, begin(1, 0x20n, 1)],
    [160, end(1, 1)],
    [150, begin(2, 0x20n, 2)],
    [160, end(2, 2)],
    [300, expect(1, 2)],
    [300, expect(2, 3)],
    [300, expect(3, 1)],
  ]);
  assert.deepEqual(result.diagnostics, [
    { code: 'lane-incomplete', seq: 9, lane: 2, expected: 3, received: 2 },
    { code: 'lane-incomplete', seq: 9, lane: 3, expected: 1, received: 0 },
  ]);
  assert.equal(result.coverage.state, 'qualified');
  assert.deepEqual(result.coverage.notices, [{ code: 'lane-incomplete', count: 2 }]);
  assert.deepEqual(
    result.calls.map(row => [row.status, row.resolution.artifact, row.inclusiveNs]),
    [['complete', first, '10'], ['complete', first, '10']],
  );
  assert.deepEqual(result.metrics.map(row => [row.symbol, row.complete]), [['collect', 2]]);
  assert.deepEqual(result.lanes, [
    { lane: 1, lossEpochs: 0, dropped: 0, expected: 2, received: 2 },
    { lane: 2, lossEpochs: 0, dropped: 0, expected: 3, received: 2 },
    { lane: 3, lossEpochs: 0, dropped: 0, expected: 1, received: 0 },
  ]);
});

test('expectations reject overruns, undeclared lanes, duplicates and single-sequence use', () => {
  assert.throws(() => runBuffered([
    [100, load(1, first)],
    [150, begin(1, 0x20n, 1)],
    [160, end(1, 1)],
    [300, expect(1, 1)],
  ]), { code: 'EXPECT_EXCEEDED' });
  assert.throws(() => runBuffered([
    [100, load(1, first)],
    [150, begin(1, 0x20n, 1)],
    [160, end(1, 1)],
    [300, expect(2, 1)],
  ]), { code: 'EXPECT_UNDECLARED' });
  assert.throws(() => runBuffered([
    [100, load(1, first)],
    [300, expect(1, 1)],
    [300, expect(1, 2)],
  ]), { code: 'EXPECT_DUPLICATE' });
  const replay = new Replay(artifacts());
  assert.throws(
    () => replay.accept({ kind: 'expect', seq: 1, time: 1n, lane: 0, subjectLane: 1, expected: 1 }),
    { code: 'EXPECT_VERSION' },
  );
  assert.throws(
    () => replay.accept({ kind: 'fenceAfter', seq: 2, time: 2n, lane: 1, laneSeq: 1, systemSeq: 1 }),
    { code: 'FENCE_VERSION' },
  );
});

test('loss still truncates only its own lane in a buffered capture', () => {
  const result = runBuffered([
    [100, load(1, first)],
    [150, begin(1, 0x20n, 1)],
    [155, loss(2, 1)],
    [160, begin(2, 0x20n, 1)],
    [170, end(2, 1)],
  ]);
  assert.deepEqual(result.calls.map(row => [row.status, row.epoch, row.inclusiveNs]), [
    ['capture-loss', 0, null],
    ['complete', 1, '10'],
  ]);
  assert.deepEqual(result.lanes, [
    { lane: 1, lossEpochs: 1, dropped: 2, expected: null, received: 4 },
  ]);
});

test('contradictory fence and tick evidence stays conservative', () => {
  const result = runBuffered([
    [100, load(1, first)],
    [200, unmap(1)],
    [200, load(2, second)],
    [150, begin(1, 0x20n, 1)],
    [250, end(1, 1)],
    [250, fenceBefore(2, 1)],
  ]);
  assert.equal(result.calls[0].resolution.artifact, first);
  assert.equal(result.calls[0].status, 'unloaded-during-call');
  assert.equal(result.calls[0].inclusiveNs, null);
});

test('calls landing in the unmapped gap between generations report unmapped', () => {
  const result = runBuffered([
    [100, load(1, first)],
    [200, unmap(1)],
    [210, load(2, second)],
    [205, begin(1, 0x20n, 1)],
    [206, end(1, 1)],
  ]);
  assert.equal(result.calls[0].resolution.status, 'unmapped');
  assert.equal(result.calls[0].status, 'complete');
  assert.deepEqual(result.diagnostics.map(row => row.code), ['unmapped']);
  assert.deepEqual(result.metrics, []);
});

test('buffered replay still rejects overlapping active ranges and unknown unmaps', () => {
  assert.throws(() => runBuffered([[100, load(1, first)], [110, load(2, second)]]), { code: 'MAP_OVERLAP' });
  assert.throws(() => runBuffered([[100, unmap(1)]]), { code: 'MAP_UNKNOWN' });
  assert.throws(() => runBuffered([[100, load(1, first)], [110, unmap(1)], [120, load(1, first)]]), { code: 'MAP_REUSE' });
});
