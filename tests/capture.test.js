import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createHash } from 'node:crypto';
import { encodeCapture, readCapture } from '../src/capture/reader.js';
import {
  FRAME_BYTES, HEADER_BYTES, TAG_BYTES, frameTag, makeFrame, makeHeader, sha256,
} from '../src/capture/wire.js';

const session = 'f1'.repeat(16);
const artifact = 'a2'.repeat(32);
const bias = 0xfedcba9876543210n;
const events = [
  { kind: 'map', time: 100n, instance: 7, artifact, bias },
  { kind: 'enter', time: 105n, lane: 3, call: 42, pc: bias + 0x23n },
  { kind: 'loss', time: 106n, lane: 3, dropped: 8 },
  { kind: 'exit', time: 110n, lane: 3, call: 42 },
  { kind: 'unmap', time: 111n, instance: 7 },
];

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

function fixedCapture(sequence, time, event = events[1]) {
  const header = makeHeader(session);
  const frame = makeFrame({ ...event, time }, sequence);
  const digest = createHash('sha256').update(header).update(frame).digest('hex');
  const seal = makeFrame({ kind: 'seal', time, count: 1, digest }, 2);
  return Buffer.concat([header, frame, seal]);
}

test('arbitrary chunk boundaries preserve the exact same evidence and 64-bit fields', async () => {
  const bytes = encodeCapture(session, events);
  const expected = [
    { session, version: 1, clock: 'monotonic-ns' },
    { ...events[0], lane: 0, seq: 1 },
    { ...events[1], seq: 2 },
    { ...events[2], seq: 3 },
    { ...events[3], seq: 4 },
    { ...events[4], lane: 0, seq: 5 },
  ];
  for (const count of [1, 2, 7, 24, 39, 40, 61, bytes.length]) {
    const result = await decode(chunksOf(bytes, count));
    assert.deepEqual(result.record, expected);
    assert.deepEqual(result.summary, {
      ...expected[0],
      events: events.length,
      lastNs: 111n,
      byteLength: bytes.length,
      captureSha256: sha256(bytes),
    });
  }
});

test('a changed frame body is rejected before its event reaches replay', async () => {
  const bytes = encodeCapture(session, events);
  bytes[HEADER_BYTES + FRAME_BYTES + 7] ^= 0x20;
  let observed = 0;
  await assert.rejects(
    readCapture([bytes], { onEvent: () => observed++ }),
    { code: 'FRAME_DIGEST', details: { offset: HEADER_BYTES, seq: 1 } },
  );
  assert.equal(observed, 0);
});

test('resealing one frame does not repair a mismatched capture transcript', async () => {
  const bytes = encodeCapture(session, events);
  const length = FRAME_BYTES + 44;
  const block = bytes.subarray(HEADER_BYTES, HEADER_BYTES + length);
  block[FRAME_BYTES + 4] ^= 0x80;
  frameTag(block).copy(bytes, HEADER_BYTES + length);
  await assert.rejects(decode(chunksOf(bytes, 13)), { code: 'SEAL' });
});

test('bad counts fail even when the seal frame itself is intact', async () => {
  const bytes = encodeCapture(session, events);
  const sealLen = FRAME_BYTES + 36 + TAG_BYTES;
  const seal = bytes.subarray(bytes.length - sealLen);
  seal.writeUInt32LE(20, FRAME_BYTES);
  frameTag(seal.subarray(0, -TAG_BYTES)).copy(seal, sealLen - TAG_BYTES);
  await assert.rejects(decode([bytes]), { code: 'SEAL' });
});

test('raw record renumbering is detected separately from recorder-declared loss', async () => {
  await assert.rejects(decode([fixedCapture(2, 2n)]), { code: 'SEQUENCE' });
  const result = await decode([encodeCapture(session, [events[2]])]);
  assert.equal(result.record[1].dropped, 8);
  assert.equal(result.summary.events, 1);
});

test('clock reversal is rejected by the recorder and by the reader independently', async () => {
  assert.throws(() => encodeCapture(session, [events[1], events[0]]), { code: 'CLOCK' });
  const bytes = encodeCapture(session, [events[1], events[3]]);
  const start = HEADER_BYTES + FRAME_BYTES + 12 + TAG_BYTES;
  const region = bytes.subarray(start, start + FRAME_BYTES + 4);
  region.writeBigUInt64LE(104n, 8);
  frameTag(region).copy(bytes, start + region.length);
  await assert.rejects(decode([bytes]), { code: 'CLOCK' });
});

test('a seal must end the capture exactly, regardless of chunk boundary', async () => {
  const complete = encodeCapture(session, []);
  const empty = await decode([complete]);
  assert.equal(empty.summary.events, 0);
  assert.equal(empty.summary.lastNs, 0n);
  for (const input of [[complete, Buffer.of(1)], [Buffer.concat([complete, Buffer.of(1)])]]) {
    await assert.rejects(decode(input), { code: 'TRAILING' });
  }
  for (const len of [0, 4, HEADER_BYTES, complete.length - 1]) {
    await assert.rejects(decode([complete.subarray(0, len)]), { code: 'TRUNCATED' });
  }
});

test('header version, reserved fields, and frame shapes have explicit errors', async () => {
  const initial = encodeCapture(session, events);
  const cases = [
    [0, 0, 'MAGIC'],
    [8, 2, 'VERSION'],
    [32, 1, 'HEADER'],
    [HEADER_BYTES, 63, 'FRAME_LENGTH'],
    [HEADER_BYTES + 16, 1, 'LANE'],
    [HEADER_BYTES + 18, 67, 'KIND'],
    [HEADER_BYTES + 19, 1, 'FRAME_FLAGS'],
  ];
  for (const [offset, replacement, code] of cases) {
    const bytes = Buffer.from(initial);
    bytes[offset] = replacement;
    await assert.rejects(decode([bytes]), { code });
  }
});

test('writer rejects data outside the representation bounds', () => {
  assert.throws(() => encodeCapture('0'.repeat(32), []), { code: 'SESSION' });
  assert.throws(() => encodeCapture(session, [{ ...events[1], lane: 0 }]), { code: 'LANE' });
  assert.throws(() => encodeCapture(session, [{ ...events[1], pc: 1n << 64n }]), { code: 'ENCODE' });
  assert.throws(() => encodeCapture(session, [{ ...events[1], call: 0 }]), { code: 'ENCODE' });
  assert.throws(() => encodeCapture(session, [{ ...events[0], artifact: 'missing' }]), { code: 'ENCODE' });
});
