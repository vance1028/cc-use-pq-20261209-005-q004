import { createHash } from 'node:crypto';
import {
  FRAME_BYTES, HEADER_BYTES, MAX_CAPTURE_BYTES, MAX_EVENTS, TAG_BYTES,
  frameTag, makeFrame, makeHeader, parseCaptureHeader, parseFrameHeader, parsePayload,
} from './wire.js';
import { requireEvidence } from '../errors.js';

class CaptureReader {
  #pending = Buffer.alloc(0);
  #offset = 0;
  #length = 0;
  #transcript = createHash('sha256');
  #whole = createHash('sha256');
  #header;
  #sealed = false;
  #count = 0;
  #lastTime = 0n;
  #laneStates = new Map();

  constructor(onHeader, onEvent) {
    this.onHeader = onHeader;
    this.onEvent = onEvent;
  }

  push(chunk) {
    requireEvidence(Buffer.isBuffer(chunk) || chunk instanceof Uint8Array, 'INPUT', 'Expected capture bytes');
    this.#length += chunk.length;
    requireEvidence(this.#length <= MAX_CAPTURE_BYTES, 'CAPTURE_SIZE', 'Capture exceeds its size limit');
    if (chunk.length === 0) return;
    requireEvidence(!this.#sealed, 'TRAILING', 'Unexpected data after capture seal', { offset: this.#offset });
    this.#whole.update(chunk);
    let bytes = this.#pending.length
      ? Buffer.concat([this.#pending, chunk])
      : Buffer.from(chunk.buffer, chunk.byteOffset, chunk.byteLength);
    let cursor = 0;
    if (!this.#header && bytes.length >= HEADER_BYTES) {
      const header = bytes.subarray(0, HEADER_BYTES);
      this.#header = parseCaptureHeader(header);
      this.#transcript.update(header);
      this.onHeader?.(this.#header);
      this.#offset = HEADER_BYTES;
      cursor = HEADER_BYTES;
    }
    while (this.#header && bytes.length - cursor >= FRAME_BYTES) {
      const header = parseFrameHeader(
        bytes.subarray(cursor, cursor + FRAME_BYTES), this.#offset, this.#header.version,
      );
      const dataLength = FRAME_BYTES + header.length;
      const end = cursor + dataLength + TAG_BYTES;
      if (end > bytes.length) break;
      const data = bytes.subarray(cursor, cursor + dataLength);
      const tag = bytes.subarray(cursor + dataLength, end);
      requireEvidence(
        frameTag(data).equals(tag), 'FRAME_DIGEST', 'Frame checksum does not match',
        { offset: this.#offset, seq: header.seq },
      );
      this.#consume(header, data.subarray(FRAME_BYTES), bytes.subarray(cursor, end));
      this.#offset += end - cursor;
      cursor = end;
      if (this.#sealed) {
        requireEvidence(cursor === bytes.length, 'TRAILING', 'Unexpected data after capture seal', { offset: this.#offset });
        break;
      }
    }
    this.#pending = Buffer.from(bytes.subarray(cursor));
  }

  #consume(header, payload, frameBytes) {
    const location = { offset: header.offset, seq: header.seq };
    let event;
    if (this.#header.version === 2) {
      event = this.#consumeBuffered(header, payload, location);
    } else {
      requireEvidence(header.seq === this.#count + 1, 'SEQUENCE', 'Frame sequence is not contiguous', location);
      requireEvidence(header.time >= this.#lastTime, 'CLOCK', 'Capture clock moved backward', location);
      this.#lastTime = header.time;
      event = parsePayload(header, payload);
    }
    if (event.kind === 'seal') {
      requireEvidence(
        event.count === this.#count && event.digest === this.#transcript.digest('hex'),
        'SEAL', 'Capture seal does not cover the preceding frames', location,
      );
      this.#sealed = true;
      return;
    }
    requireEvidence(this.#count < MAX_EVENTS, 'EVENT_LIMIT', 'Capture contains too many frames', location);
    this.#count += 1;
    this.#transcript.update(frameBytes);
    this.onEvent?.(event);
  }

  // Buffered captures keep each lane's own order reliable while lanes may
  // interleave freely in the file. Sequence numbers and the clock are checked
  // per lane; every frame also gets a global arrival sequence as `seq`, and
  // the recorder's per-lane number is preserved as `laneSeq`.
  #consumeBuffered(header, payload, location) {
    let state = this.#laneStates.get(header.lane);
    if (!state) {
      state = { nextSeq: 1, lastTime: 0n };
      this.#laneStates.set(header.lane, state);
    }
    requireEvidence(
      header.seq === state.nextSeq, 'SEQUENCE', 'Lane sequence is not contiguous',
      { ...location, lane: header.lane },
    );
    requireEvidence(
      header.time >= state.lastTime, 'CLOCK', 'Lane clock moved backward',
      { ...location, lane: header.lane },
    );
    state.nextSeq += 1;
    state.lastTime = header.time;
    if (header.time > this.#lastTime) this.#lastTime = header.time;
    return { ...parsePayload(header, payload), seq: this.#count + 1, laneSeq: header.seq };
  }

  finish() {
    requireEvidence(
      this.#sealed, 'TRUNCATED', 'Capture ended without a complete seal',
      { offset: this.#offset, remaining: this.#pending.length },
    );
    return {
      ...this.#header,
      events: this.#count,
      lastNs: this.#lastTime,
      byteLength: this.#length,
      captureSha256: this.#whole.digest('hex'),
    };
  }
}

export async function readCapture(chunks, { onHeader, onEvent } = {}) {
  const reader = new CaptureReader(onHeader, onEvent);
  for await (const chunk of chunks) reader.push(chunk);
  return reader.finish();
}

export function encodeCapture(session, events, version = 1) {
  requireEvidence(version === 1 || version === 2, 'ENCODE', 'Unsupported capture version');
  if (version === 2) return encodeBuffered(session, events);
  const header = makeHeader(session);
  const transcript = createHash('sha256').update(header);
  const blocks = [header];
  let lastTime = 0n;
  let count = 0;
  let length = header.length;
  for (const event of events) {
    requireEvidence(event.kind !== 'seal', 'ENCODE', 'Seal is generated by the writer');
    requireEvidence(count < MAX_EVENTS, 'EVENT_LIMIT', 'Capture contains too many frames');
    const frame = makeFrame(event, count + 1);
    const eventTime = frame.readBigUInt64LE(8);
    requireEvidence(eventTime >= lastTime, 'CLOCK', 'Capture clock moved backward');
    lastTime = eventTime;
    count += 1;
    length += frame.length;
    requireEvidence(length <= MAX_CAPTURE_BYTES, 'CAPTURE_SIZE', 'Capture exceeds its size limit');
    transcript.update(frame);
    blocks.push(frame);
  }
  const seal = makeFrame(
    { kind: 'seal', count, digest: transcript.digest('hex'), time: lastTime },
    count + 1,
  );
  requireEvidence(length + seal.length <= MAX_CAPTURE_BYTES, 'CAPTURE_SIZE', 'Capture exceeds its size limit');
  blocks.push(seal);
  return Buffer.concat(blocks, length + seal.length);
}

// Buffered writer: frames are numbered per lane in the order they are given,
// lanes may interleave freely, and only each lane's own clock must not move
// backward. The seal sits on lane zero and carries the horizon of the whole
// capture (the largest observed timestamp).
function encodeBuffered(session, events) {
  const header = makeHeader(session, 2);
  const transcript = createHash('sha256').update(header);
  const blocks = [header];
  const lanes = new Map();
  let maxTime = 0n;
  let count = 0;
  let length = header.length;
  for (const event of events) {
    requireEvidence(event.kind !== 'seal', 'ENCODE', 'Seal is generated by the writer');
    requireEvidence(count < MAX_EVENTS, 'EVENT_LIMIT', 'Capture contains too many frames');
    const lane = event.lane ?? 0;
    let state = lanes.get(lane);
    if (!state) {
      state = { nextSeq: 1, lastTime: 0n };
      lanes.set(lane, state);
    }
    const frame = makeFrame(event, state.nextSeq);
    const eventTime = frame.readBigUInt64LE(8);
    requireEvidence(eventTime >= state.lastTime, 'CLOCK', 'Lane clock moved backward');
    state.lastTime = eventTime;
    state.nextSeq += 1;
    if (eventTime > maxTime) maxTime = eventTime;
    count += 1;
    length += frame.length;
    requireEvidence(length <= MAX_CAPTURE_BYTES, 'CAPTURE_SIZE', 'Capture exceeds its size limit');
    transcript.update(frame);
    blocks.push(frame);
  }
  const seal = makeFrame(
    { kind: 'seal', count, digest: transcript.digest('hex'), time: maxTime },
    lanes.get(0)?.nextSeq ?? 1,
  );
  requireEvidence(length + seal.length <= MAX_CAPTURE_BYTES, 'CAPTURE_SIZE', 'Capture exceeds its size limit');
  blocks.push(seal);
  return Buffer.concat(blocks, length + seal.length);
}
