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
    this.received = 0;
    this.fences = [];
  }

  begin(event, resolution) {
    const parent = this.stack.at(-1);
    const frame = {
      call: event.call,
      lane: event.lane,
      epoch: this.epoch,
      entrySeq: event.seq,
      enterLaneSeq: event.laneSeq,
      start: event.time,
      parentSeq: parent?.entrySeq ?? null,
      pc: addressText(event.pc),
      pcBig: event.pc,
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
    return callResult(finished, event.seq, event.time, inclusive, 'complete', event.laneSeq);
  }

  invalidate(event, reason) {
    const incomplete = this.stack.map(frame =>
      callResult(frame, event.seq, event.time, null, reason, event.laneSeq),
    );
    this.stack.length = 0;
    this.openIds.clear();
    this.epoch += 1;
    return incomplete;
  }

  // Strongest recorder-vouched bounds around lane position `pos`: every
  // after-fence before `pos` and every before-fence past `pos` applies.
  boundsAt(pos) {
    let afterSys = null;
    let beforeSys = null;
    for (const fence of this.fences) {
      if (fence.after && fence.pos < pos) {
        afterSys = afterSys === null ? fence.sys : Math.max(afterSys, fence.sys);
      }
      if (!fence.after && fence.pos > pos) {
        beforeSys = beforeSys === null ? fence.sys : Math.min(beforeSys, fence.sys);
      }
    }
    return { afterSys, beforeSys };
  }
}

function callResult(frame, endSeq, end, inclusive, status, exitLaneSeq) {
  const row = {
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
  if (frame.enterLaneSeq !== undefined) {
    row.enterLaneSeq = frame.enterLaneSeq;
    row.exitLaneSeq = exitLaneSeq ?? null;
    row.pcBig = frame.pcBig;
  }
  return row;
}

export class Replay {
  #lanes = new Map();
  #diagnostics = [];
  #calls = [];
  #version;
  #expects = new Map();
  #sysEvents = new Map();

  constructor(artifacts, { version = 1 } = {}) {
    this.maps = new MapTimeline(artifacts);
    this.#version = version;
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
    if (this.#version === 2) {
      // Buffered lanes resolve against the sealed mapping history at finish;
      // arrival order says nothing about which generation served the call.
      lane.begin(event, null);
      return;
    }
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

  #expect(event) {
    const location = { seq: event.seq, lane: event.subjectLane };
    requireEvidence(this.#version === 2, 'EXPECT_VERSION', 'Lane expectations need a buffered capture', location);
    requireEvidence(
      !this.#expects.has(event.subjectLane),
      'EXPECT_DUPLICATE', 'Lane expectation was declared twice', location,
    );
    requireEvidence(this.#expects.size < MAX_LANES, 'LANE_LIMIT', 'Excess capture lanes', location);
    this.#expects.set(event.subjectLane, event.expected);
  }

  #noteSystem(event) {
    if (this.#version === 2) this.#sysEvents.set(event.laneSeq, event.kind);
  }

  #unmap(event) {
    this.maps.applyUnload(event);
    if (this.#version === 2) {
      // Arrival order is flush order, so an unload says nothing about calls
      // still open in the lanes; the finish pass decides with tick and fence
      // evidence instead.
      return;
    }
    for (const lane of this.#lanes.values()) {
      if (!lane.stack.some(frame => frame.resolution.instance === event.instance)) continue;
      const laneEvent = { ...event, lane: lane.id };
      this.#diagnose(laneEvent, 'unload-with-open-call', { instance: event.instance });
      this.#interrupt(lane, laneEvent, 'unloaded-during-call');
    }
  }

  accept(event) {
    if (event.kind === 'map') {
      this.#noteSystem(event);
      this.maps.applyLoad(event);
      return;
    }
    if (event.kind === 'unmap') {
      this.#noteSystem(event);
      this.#unmap(event);
      return;
    }
    if (event.kind === 'expect') {
      this.#expect(event);
      return;
    }
    const lane = this.#lane(event.lane);
    lane.received += 1;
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
      case 'fenceAfter':
      case 'fenceBefore':
        requireEvidence(
          this.#version === 2,
          'FENCE_VERSION', 'Lane fences need a buffered capture',
          { seq: event.seq, lane: event.lane },
        );
        lane.fences.push({
          pos: event.laneSeq,
          after: event.kind === 'fenceAfter',
          sys: event.systemSeq,
        });
        break;
      default:
        throw new Error('Replay received an unknown event kind');
    }
  }

  finish(evidence) {
    if (this.#version === 2) return this.#finishBuffered(evidence);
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

  #resolveCall(call) {
    const lane = this.#lanes.get(call.lane);
    const resolution = this.maps.resolveAt(
      call.pcBig, BigInt(call.startNs), lane.boundsAt(call.enterLaneSeq),
    );
    if (resolution.status !== 'resolved') {
      this.#diagnose({ seq: call.entrySeq, lane: call.lane }, resolution.status, { pc: call.pc });
    }
    return resolution;
  }

  // A complete call keeps its measured duration only while evidence cannot
  // place its exit at or after the unload of the generation that served it.
  // The exit is proven safe by an earlier tick or by a recorder fence; an
  // exact boundary tick with no fence stays suspicious and loses the times.
  #checkUnload(call) {
    if (call.resolution.status !== 'resolved') return;
    const gen = this.maps.generation(call.resolution.instance);
    if (!gen || gen.unloadNs === null || gen.unloadNs === undefined) return;
    const end = BigInt(call.endNs);
    const bounds = this.#lanes.get(call.lane).boundsAt(call.exitLaneSeq);
    const before = end < gen.unloadNs
      || (bounds.beforeSys !== null && gen.unloadSys !== null && bounds.beforeSys <= gen.unloadSys);
    const after = end > gen.unloadNs
      || (bounds.afterSys !== null && gen.unloadSys !== null && bounds.afterSys >= gen.unloadSys);
    if (before && !after) return;
    call.status = 'unloaded-during-call';
    call.inclusiveNs = null;
    call.exclusiveNs = null;
    this.#diagnose(
      { seq: gen.unloadSeq, lane: call.lane },
      'unload-with-open-call',
      { instance: gen.instance },
    );
  }

  #finishBuffered(evidence) {
    for (const lane of this.#lanes.values()) {
      for (const fence of lane.fences) {
        requireEvidence(
          this.#sysEvents.has(fence.sys),
          'FENCE_REFERENCE', 'Fence refers to an unknown system event',
          { lane: lane.id, laneSeq: fence.pos, systemSeq: fence.sys },
        );
      }
    }
    for (const call of this.#calls) {
      call.resolution = this.#resolveCall(call);
    }
    for (const call of this.#calls) {
      if (call.status === 'complete') this.#checkUnload(call);
    }
    for (const lane of this.#lanes.values()) {
      if (lane.stack.length === 0) continue;
      let unloaded = null;
      for (const frame of lane.stack) {
        frame.resolution = this.maps.resolveAt(frame.pcBig, frame.start, lane.boundsAt(frame.enterLaneSeq));
        if (frame.resolution.status !== 'resolved') {
          this.#diagnose({ seq: frame.entrySeq, lane: lane.id }, frame.resolution.status, { pc: frame.pc });
        }
        if (frame.resolution.status === 'resolved') {
          const gen = this.maps.generation(frame.resolution.instance);
          if (gen && gen.unloadNs !== null && gen.unloadNs !== undefined) unloaded ??= gen;
        }
      }
      const event = { seq: evidence.events + 1, time: evidence.lastNs, lane: lane.id };
      if (unloaded) {
        this.#diagnose(
          { seq: unloaded.unloadSeq, lane: lane.id },
          'unload-with-open-call',
          { instance: unloaded.instance },
        );
        this.#interrupt(lane, event, 'unloaded-during-call');
      } else {
        this.#diagnose(event, 'open-at-seal', { count: lane.stack.length });
        this.#interrupt(lane, event, 'open-at-seal');
      }
    }
    if (this.#expects.size > 0) {
      for (const laneId of this.#lanes.keys()) {
        requireEvidence(
          this.#expects.has(laneId),
          'EXPECT_UNDECLARED', 'Lane has records but no declared expectation',
          { lane: laneId },
        );
      }
      for (const [subjectLane, expected] of this.#expects) {
        const received = this.#lanes.get(subjectLane)?.received ?? 0;
        requireEvidence(
          received <= expected,
          'EXPECT_EXCEEDED', 'Lane produced more records than declared',
          { lane: subjectLane, expected, received },
        );
        if (received < expected) {
          this.#diagnostics.push({
            code: 'lane-incomplete',
            seq: evidence.events + 1,
            lane: subjectLane,
            expected,
            received,
          });
        }
      }
    }
    const laneIds = new Set([...this.#lanes.keys(), ...this.#expects.keys()]);
    return {
      evidence: { ...evidence, lastNs: evidence.lastNs.toString() },
      mappings: this.maps.records(),
      calls: this.#calls
        .sort((left, right) => left.entrySeq - right.entrySeq)
        .map(call => ({
          call: call.call,
          lane: call.lane,
          epoch: call.epoch,
          entrySeq: call.entrySeq,
          parentSeq: call.parentSeq,
          endSeq: call.endSeq,
          pc: call.pc,
          resolution: call.resolution,
          startNs: call.startNs,
          endNs: call.endNs,
          status: call.status,
          inclusiveNs: call.inclusiveNs,
          exclusiveNs: call.exclusiveNs,
          laneSeq: call.enterLaneSeq,
        })),
      diagnostics: this.#diagnostics,
      lanes: [...laneIds].sort((a, b) => a - b).map(id => {
        const lane = this.#lanes.get(id);
        return {
          lane: id,
          lossEpochs: lane?.epoch ?? 0,
          dropped: lane?.lostFrames ?? 0,
          expected: this.#expects.get(id) ?? null,
          received: lane?.received ?? 0,
        };
      }),
    };
  }
}
