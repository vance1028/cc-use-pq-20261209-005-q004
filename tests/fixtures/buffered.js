import assert from 'node:assert/strict';
import { writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { encodeCapture } from '../../src/capture/reader.js';

const MAP_TICK = 1000n;
const SWAP_TICK = 2000n;
const FINAL_TICK = 3000n;
const OLD_BASE = 1100n;
const NEW_BASE = 2100n;
const TICK_STEP = 10n;

function callsOf(run) {
  return run.events.filter(event => event.kind === 'enter' || event.kind === 'exit');
}

function rebase(events, fromBias, toBias) {
  return events.map(event =>
    event.kind === 'enter' ? { ...event, pc: event.pc - fromBias + toBias } : { ...event },
  );
}

function retime(events, base) {
  return events.map((event, index) => ({ ...event, time: base + BigInt(index) * TICK_STEP }));
}

// Builds a buffered (version 2) capture of a hot plugin swap: the old
// reduction plugin is unloaded and the new one takes over the same address.
// Two worker lanes flush their local buffers late, so arrival order is flush
// order, not observation order. Lane 1 serves the old generation, lane 2 the
// new one, and lane 3 holds one call at the exact swap tick with no fence
// evidence, which must stay contested. Lane 1 and lane 2 each carry one
// boundary call at the swap tick that a recorder fence settles.
export function synthesizeHotSwap(oldRun, newRun, { truncateLane2 = false } = {}) {
  const oldMap = oldRun.events.find(event => event.kind === 'map');
  const newMap = newRun.events.find(event => event.kind === 'map');
  const bias = oldMap.bias;
  const oldEntry = oldRun.events.find(event => event.kind === 'enter');
  const newEntry = newRun.events.find(event => event.kind === 'enter');
  const oldOffset = oldEntry.pc - oldMap.bias;
  const newOffset = newEntry.pc - newMap.bias;
  assert.equal(oldOffset, newOffset, 'fixture variants moved their entry symbol');
  const boundaryPc = bias + oldOffset;

  const oldCalls = retime(rebase(callsOf(oldRun), oldMap.bias, bias), OLD_BASE);
  const newCalls = retime(rebase(callsOf(newRun), newMap.bias, bias), NEW_BASE);
  const lane2 = [
    { kind: 'fenceAfter', time: SWAP_TICK, lane: 2, systemSeq: 3 },
    { kind: 'enter', time: SWAP_TICK, lane: 2, call: 91, pc: boundaryPc },
    { kind: 'exit', time: SWAP_TICK, lane: 2, call: 91 },
    ...newCalls.map(event => ({ ...event, lane: 2 })),
  ];
  const arrivedLane2 = truncateLane2 ? lane2.slice(0, 3) : lane2;
  const lane1 = [
    ...oldCalls.map(event => ({ ...event, lane: 1 })),
    { kind: 'enter', time: SWAP_TICK, lane: 1, call: 90, pc: boundaryPc },
    { kind: 'exit', time: SWAP_TICK, lane: 1, call: 90 },
    { kind: 'fenceBefore', time: SWAP_TICK, lane: 1, systemSeq: 2 },
  ];
  const lane3 = [
    { kind: 'enter', time: SWAP_TICK, lane: 3, call: 92, pc: boundaryPc },
    { kind: 'exit', time: SWAP_TICK, lane: 3, call: 92 },
  ];
  const events = [
    { kind: 'map', time: MAP_TICK, instance: 1, artifact: oldMap.artifact, bias },
    ...arrivedLane2,
    { kind: 'unmap', time: SWAP_TICK, instance: 1 },
    { kind: 'map', time: SWAP_TICK, instance: 2, artifact: newMap.artifact, bias },
    ...lane3,
    ...lane1,
    { kind: 'unmap', time: FINAL_TICK, instance: 2 },
    { kind: 'expect', time: FINAL_TICK, subjectLane: 1, expected: lane1.length },
    { kind: 'expect', time: FINAL_TICK, subjectLane: 2, expected: lane2.length },
    { kind: 'expect', time: FINAL_TICK, subjectLane: 3, expected: lane3.length },
  ];
  return { events, boundaryPc, expected: { lane1: lane1.length, lane2: lane2.length, lane3: lane3.length } };
}

export async function writeHotSwap(root, oldRun, newRun, session, options = {}) {
  const capture = join(root, session + '.ctrc');
  const swap = synthesizeHotSwap(oldRun, newRun, options);
  await writeFile(capture, encodeCapture(session, swap.events, 2));
  return {
    capture,
    catalog: oldRun.catalog,
    workload: oldRun.workload,
    ...swap,
  };
}
