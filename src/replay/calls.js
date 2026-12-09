import { requireEvidence } from '../errors.js';
import { MapTimeline, addressText } from './mappings.js';

const MAX_LANES = 2048;
const MAX_DEPTH = 512;

class Lane {
  constructor(id) {
    this.id = id;
    this.stack = [];
    this.openIds = new Set();
    this.lostFrames = 0;
    this.epoch = 0;
  }

  begin(event, resolution) {
    const parent = this.stack.at(-1);
    const frame = {
      call: event.call,
      lane: event.lane,
      epoch: this.epoch,
      entrySeq: event.seq,
      start: event.time,
      parentSeq: parent?.entrySeq ?? null,
      pc: addressText(event.pc),
      resolution,
      childrenNs: 0n,
    };
    this.stack.push(frame);
    this.openIds.add(event.call);
  }

  close(event) {
    const finished = this.stack.pop();
    this.openIds.delete(finished.call);
    const inclusive = event.time - finished.start;
    const parent = this.stack.at(-1);
    if (parent) parent.childrenNs += inclusive;
    return callResult(finished, event.seq, event.time, inclusive, 'complete');
  }

  invalidate(event, reason) {
    const incomplete = this.stack.map(frame =>
      callResult(frame, event.seq, event.time, null, reason),
    );
    this.stack.length = 0;
    this.openIds.clear();
    this.epoch += 1;
    return incomplete;
  }
}

function callResult(frame, endSeq, end, inclusive, status) {
  return {
    call: frame.call,
    lane: frame.lane,
    epoch: frame.epoch,
    entrySeq: frame.entrySeq,
    parentSeq: frame.parentSeq,
    endSeq,
    pc: frame.pc,
    resolution: frame.resolution,
    startNs: frame.start.toString(),
    endNs: end.toString(),
    status,
    inclusiveNs: inclusive?.toString() ?? null,
    exclusiveNs: inclusive === null ? null : (inclusive - frame.childrenNs).toString(),
  };
}

export class Replay {
  #lanes = new Map();
  #diagnostics = [];
  #calls = [];

  constructor(artifacts) {
    this.maps = new MapTimeline(artifacts);
  }

  #lane(id) {
    let lane = this.#lanes.get(id);
    if (!lane) {
      requireEvidence(this.#lanes.size < MAX_LANES, 'LANE_LIMIT', 'Excess capture lanes', { lane: id });
      lane = new Lane(id);
      this.#lanes.set(id, lane);
    }
    return lane;
  }

  #diagnose(event, code, details = {}) {
    this.#diagnostics.push({ code, seq: event.seq, lane: event.lane, ...details });
  }

  #interrupt(lane, event, reason) {
    for (const call of lane.invalidate(event, reason)) this.#calls.push(call);
  }

  #enter(lane, event) {
    if (lane.openIds.has(event.call)) {
      this.#diagnose(event, 'duplicate-open-call', { call: event.call });
      this.#interrupt(lane, event, 'broken-stack');
    }
    requireEvidence(
      lane.stack.length < MAX_DEPTH, 'CALL_DEPTH', 'Excess open call depth',
      { seq: event.seq, lane: event.lane },
    );
    const resolution = this.maps.resolve(event.pc);
    if (resolution.status !== 'resolved') {
      this.#diagnose(event, resolution.status, { pc: addressText(event.pc) });
    }
    lane.begin(event, resolution);
  }

  #exit(lane, event) {
    const current = lane.stack.at(-1);
    if (!current) {
      this.#diagnose(event, 'orphan-exit', { call: event.call });
      return;
    }
    if (current.call !== event.call) {
      this.#diagnose(event, 'mismatched-exit', { call: event.call, expected: current.call });
      this.#interrupt(lane, event, 'broken-stack');
      return;
    }
    this.#calls.push(lane.close(event));
  }

  #loss(lane, event) {
    lane.lostFrames += event.dropped;
    this.#diagnose(event, 'reported-loss', { dropped: event.dropped });
    this.#interrupt(lane, event, 'capture-loss');
  }

  #unmap(event) {
    this.maps.applyUnload(event);
    for (const lane of this.#lanes.values()) {
      if (!lane.stack.some(frame => frame.resolution.instance === event.instance)) continue;
      const laneEvent = { ...event, lane: lane.id };
      this.#diagnose(laneEvent, 'unload-with-open-call', { instance: event.instance });
      this.#interrupt(lane, laneEvent, 'unloaded-during-call');
    }
  }

  accept(event) {
    if (event.kind === 'map') {
      this.maps.applyLoad(event);
      return;
    }
    if (event.kind === 'unmap') {
      this.#unmap(event);
      return;
    }
    const lane = this.#lane(event.lane);
    switch (event.kind) {
      case 'enter':
        this.#enter(lane, event);
        break;
      case 'exit':
        this.#exit(lane, event);
        break;
      case 'loss':
        this.#loss(lane, event);
        break;
      default:
        throw new Error('Replay received an unknown event kind');
    }
  }

  finish(evidence) {
    for (const lane of this.#lanes.values()) {
      if (lane.stack.length === 0) continue;
      const event = { seq: evidence.events + 1, time: evidence.lastNs, lane: lane.id };
      this.#diagnose(event, 'open-at-seal', { count: lane.stack.length });
      this.#interrupt(lane, event, 'open-at-seal');
    }
    return {
      evidence: { ...evidence, lastNs: evidence.lastNs.toString() },
      mappings: this.maps.records(),
      calls: this.#calls.sort((left, right) => left.entrySeq - right.entrySeq),
      diagnostics: this.#diagnostics,
      lanes: [...this.#lanes.values()].sort((a, b) => a.id - b.id).map(lane => ({
        lane: lane.id,
        lossEpochs: lane.epoch,
        dropped: lane.lostFrames,
      })),
    };
  }
}
