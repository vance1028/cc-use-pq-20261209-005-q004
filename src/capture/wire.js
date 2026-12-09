import { createHash } from 'node:crypto';
import { requireEvidence } from '../errors.js';

export const MAGIC = Buffer.from('CTRC01\r\n');
export const HEADER_BYTES = 40;
export const FRAME_BYTES = 24;
export const TAG_BYTES = 16;
export const MAX_PAYLOAD = 64;
export const MAX_CAPTURE_BYTES = 64 * 1024 * 1024;
export const MAX_EVENTS = 250_000;
export const MAX_U64 = (1n << 64n) - 1n;

export const SESSION_ID = /^[a-f0-9]{32}$/u;
export const SHA256 = /^[a-f0-9]{64}$/u;

const DEFINITIONS = new Map([
  [1, { kind: 'map', bytes: 44, system: true }],
  [2, { kind: 'unmap', bytes: 4, system: true }],
  [3, { kind: 'enter', bytes: 12, system: false }],
  [4, { kind: 'exit', bytes: 4, system: false }],
  [5, { kind: 'loss', bytes: 4, system: false }],
  [6, { kind: 'fenceAfter', bytes: 4, system: false, buffered: true }],
  [7, { kind: 'fenceBefore', bytes: 4, system: false, buffered: true }],
  [8, { kind: 'expect', bytes: 6, system: true, buffered: true }],
  [255, { kind: 'seal', bytes: 36, system: true }],
]);

const KIND_IDS = new Map(
  Array.from(DEFINITIONS, ([id, def]) => [def.kind, id]),
);

export function sha256(bytes) {
  return createHash('sha256').update(bytes).digest('hex');
}

export function frameTag(bytes) {
  return createHash('sha256').update(bytes).digest().subarray(0, TAG_BYTES);
}

export function parseCaptureHeader(bytes) {
  requireEvidence(bytes.subarray(0, 8).equals(MAGIC), 'MAGIC', 'Invalid capture signature');
  const version = bytes.readUInt16LE(8);
  requireEvidence(version === 1 || version === 2, 'VERSION', 'Unsupported capture version');
  requireEvidence(
    bytes.readUInt16LE(10) === 0 && bytes.readUInt32LE(12) === HEADER_BYTES
      && bytes.readBigUInt64LE(32) === 0n,
    'HEADER', 'Invalid capture header fields',
  );
  const session = bytes.subarray(16, 32).toString('hex');
  requireEvidence(session !== '0'.repeat(32), 'SESSION', 'Capture session must be nonzero');
  return { session, version, clock: 'monotonic-ns' };
}

export function parseFrameHeader(bytes, offset, version = 1) {
  const length = bytes.readUInt32LE(0);
  const seq = bytes.readUInt32LE(4);
  const time = bytes.readBigUInt64LE(8);
  const lane = bytes.readUInt16LE(16);
  const def = DEFINITIONS.get(bytes[18]);
  const location = { offset, seq };
  requireEvidence(
    bytes[19] === 0 && bytes.readUInt32LE(20) === 0,
    'FRAME_FLAGS', 'Reserved frame bits must be zero', location,
  );
  requireEvidence(
    def && (!def.buffered || version === 2),
    'KIND', 'Unknown capture frame kind', location,
  );
  requireEvidence(
    length <= MAX_PAYLOAD && length === def.bytes,
    'FRAME_LENGTH', 'Unexpected payload size for frame kind', location,
  );
  requireEvidence(def.system === (lane === 0), 'LANE', 'Frame is on the wrong lane', location);
  return { length, seq, time, lane, kind: def.kind, offset };
}

export function parsePayload(frame, payload) {
  const { kind, seq, time, lane, offset } = frame;
  const event = { kind, seq, time, lane };
  const location = { offset, seq };
  const id = payload.readUInt32LE(0);
  if (kind === 'seal') {
    return { ...event, count: id, digest: payload.subarray(4).toString('hex') };
  }
  if (kind === 'expect') {
    const subjectLane = payload.readUInt16LE(0);
    const expected = payload.readUInt32LE(2);
    requireEvidence(
      subjectLane !== 0 && expected !== 0,
      'PAYLOAD', 'Expectation needs a nonzero lane and count', location,
    );
    return { ...event, subjectLane, expected };
  }
  requireEvidence(id !== 0, 'PAYLOAD', 'Frame identifier or loss count must be nonzero', location);
  switch (kind) {
    case 'map':
      return {
        ...event,
        instance: id,
        artifact: payload.subarray(4, 36).toString('hex'),
        bias: payload.readBigUInt64LE(36),
      };
    case 'unmap':
      return { ...event, instance: id };
    case 'enter':
      return { ...event, call: id, pc: payload.readBigUInt64LE(4) };
    case 'exit':
      return { ...event, call: id };
    case 'loss':
      return { ...event, dropped: id };
    case 'fenceAfter':
    case 'fenceBefore':
      return { ...event, systemSeq: id };
    default:
      throw new Error('Frame kind was not validated');
  }
}

export function makeHeader(session, version = 1) {
  requireEvidence(SESSION_ID.test(session) && session !== '0'.repeat(32), 'SESSION', 'Invalid capture session');
  requireEvidence(version === 1 || version === 2, 'ENCODE', 'Unsupported capture version');
  const bytes = Buffer.alloc(HEADER_BYTES);
  MAGIC.copy(bytes);
  bytes.writeUInt16LE(version, 8);
  bytes.writeUInt32LE(HEADER_BYTES, 12);
  Buffer.from(session, 'hex').copy(bytes, 16);
  return bytes;
}

function unsigned(value, max, label) {
  const valid = (typeof value === 'number' && Number.isSafeInteger(value))
    || typeof value === 'bigint';
  requireEvidence(
    valid && BigInt(value) >= 0n && BigInt(value) <= BigInt(max),
    'ENCODE', 'Out of range ' + label,
  );
  return value;
}

function positiveId(value, label) {
  const id = Number(unsigned(value, 0xffffffff, label));
  requireEvidence(id > 0, 'ENCODE', 'Expected a positive ' + label);
  return id;
}

function payloadFor(event, kindId) {
  const payload = Buffer.alloc(DEFINITIONS.get(kindId).bytes);
  switch (event.kind) {
    case 'map':
      payload.writeUInt32LE(positiveId(event.instance, 'mapping instance'));
      requireEvidence(SHA256.test(event.artifact), 'ENCODE', 'Expected artifact SHA-256');
      Buffer.from(event.artifact, 'hex').copy(payload, 4);
      payload.writeBigUInt64LE(BigInt(unsigned(event.bias, MAX_U64, 'load bias')), 36);
      break;
    case 'unmap':
      payload.writeUInt32LE(positiveId(event.instance, 'mapping instance'));
      break;
    case 'enter':
      payload.writeUInt32LE(positiveId(event.call, 'call identifier'));
      payload.writeBigUInt64LE(BigInt(unsigned(event.pc, MAX_U64, 'program counter')), 4);
      break;
    case 'exit':
      payload.writeUInt32LE(positiveId(event.call, 'call identifier'));
      break;
    case 'loss':
      payload.writeUInt32LE(positiveId(event.dropped, 'loss count'));
      break;
    case 'fenceAfter':
    case 'fenceBefore':
      payload.writeUInt32LE(positiveId(event.systemSeq, 'system sequence'));
      break;
    case 'expect': {
      const subjectLane = Number(unsigned(event.subjectLane, 0xffff, 'lane'));
      requireEvidence(subjectLane > 0, 'ENCODE', 'Expected a nonzero expectation lane');
      payload.writeUInt16LE(subjectLane, 0);
      payload.writeUInt32LE(positiveId(event.expected, 'expectation'), 2);
      break;
    }
    case 'seal':
      payload.writeUInt32LE(event.count);
      Buffer.from(event.digest, 'hex').copy(payload, 4);
      break;
  }
  return payload;
}

export function makeFrame(event, sequence) {
  const kindId = KIND_IDS.get(event.kind);
  requireEvidence(kindId, 'ENCODE', 'Unknown kind in capture writer');
  const def = DEFINITIONS.get(kindId);
  const lane = Number(unsigned(event.lane ?? 0, 0xffff, 'lane'));
  requireEvidence(def.system === (lane === 0), 'LANE', 'Frame is on the wrong lane');
  const time = BigInt(unsigned(event.time, MAX_U64, 'timestamp'));
  const payload = payloadFor(event, kindId);
  const frame = Buffer.alloc(FRAME_BYTES + payload.length + TAG_BYTES);
  frame.writeUInt32LE(payload.length, 0);
  frame.writeUInt32LE(sequence, 4);
  frame.writeBigUInt64LE(time, 8);
  frame.writeUInt16LE(lane, 16);
  frame[18] = kindId;
  payload.copy(frame, FRAME_BYTES);
  const dataLength = FRAME_BYTES + payload.length;
  frameTag(frame.subarray(0, dataLength)).copy(frame, dataLength);
  return frame;
}
