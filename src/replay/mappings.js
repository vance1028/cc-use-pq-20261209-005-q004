import { MAX_U64 } from '../capture/wire.js';
import { symbolsAt, upperBound } from '../elf/image.js';
import { requireEvidence } from '../errors.js';

const MAX_ACTIVE = 512;
const MAX_INSTANCES = 8192;

export const addressText = value => '0x' + value.toString(16);

export class MapTimeline {
  #active = new Map();
  #history = new Map();
  #ranges = [];
  #loadSys = new Map();
  #unloadSys = new Map();

  constructor(artifacts) {
    this.artifacts = artifacts;
  }

  applyLoad(event) {
    const { instance, artifact: digest, bias, seq, time } = event;
    const location = { instance, seq };
    requireEvidence(!this.#history.has(instance), 'MAP_REUSE', 'Mapping identifier was previously used', location);
    requireEvidence(this.#active.size < MAX_ACTIVE, 'MAP_LIMIT', 'Excess active mappings', location);
    requireEvidence(this.#history.size < MAX_INSTANCES, 'MAP_LIMIT', 'Excess mapping history', location);
    const artifact = this.artifacts.get(digest);
    requireEvidence(artifact, 'ARTIFACT_MISSING', 'Mapping has no verified ELF artifact', { ...location, artifact: digest });
    requireEvidence(
      artifact.image.type !== 'executable' || bias === 0n,
      'MAP_BIAS', 'A fixed-address executable needs a zero load bias', location,
    );
    const added = artifact.image.ranges.map(range => {
      const start = bias + range.start;
      const end = bias + range.end;
      requireEvidence(end <= MAX_U64 + 1n, 'MAP_RANGE', 'Relocated code exceeds the address space', location);
      return { start, end, instance };
    });
    const ranges = [...this.#ranges, ...added].sort((a, b) =>
      a.start < b.start ? -1 : a.start > b.start ? 1 : 0,
    );
    for (let index = 1; index < ranges.length; index += 1) {
      requireEvidence(
        ranges[index - 1].end <= ranges[index].start,
        'MAP_OVERLAP', 'Two active executable ranges overlap', location,
      );
    }
    const record = {
      instance,
      digest,
      component: artifact.component,
      artifactSize: artifact.size,
      bias,
      loadSeq: seq,
      loadNs: time,
      unloadSeq: null,
      unloadNs: null,
      ranges: added.map(({ start, end }) => ({ start, end })),
    };
    this.#history.set(instance, record);
    this.#active.set(instance, { bias, artifact, record });
    this.#ranges = ranges;
    this.#loadSys.set(instance, event.laneSeq ?? null);
  }

  applyUnload(event) {
    const { instance, seq, time } = event;
    const mapping = this.#active.get(instance);
    requireEvidence(mapping, 'MAP_UNKNOWN', 'Unloading a mapping that is not active', { instance, seq });
    mapping.record.unloadSeq = seq;
    mapping.record.unloadNs = time;
    this.#active.delete(instance);
    this.#ranges = this.#ranges.filter(range => range.instance !== instance);
    this.#unloadSys.set(instance, event.laneSeq ?? null);
  }

  #symbolize(artifact, offset) {
    const candidates = symbolsAt(artifact.image, offset);
    const describe = ({ name, start, end }) => ({
      name,
      start: addressText(start),
      end: addressText(end),
    });
    if (candidates.length === 1) {
      return { status: 'resolved', symbol: describe(candidates[0]) };
    }
    if (candidates.length === 0) return { status: 'no-symbol' };
    return {
      status: 'ambiguous',
      count: candidates.length,
      candidates: candidates.slice(0, 12).map(describe),
    };
  }

  resolve(pc) {
    const i = upperBound(this.#ranges, pc) - 1;
    const range = this.#ranges[i];
    if (!range || pc >= range.end) return { status: 'unmapped' };
    const mapping = this.#active.get(range.instance);
    const { artifact, bias } = mapping;
    const offset = pc - bias;
    return {
      instance: range.instance,
      artifact: artifact.digest,
      component: artifact.component,
      offset: addressText(offset),
      ...this.#symbolize(artifact, offset),
    };
  }

  // Buffered captures resolve a call only once every mapping generation is
  // known. A generation stays a candidate while the observation tick lies
  // inside its [load, unload] window — both bounds included, because equal
  // ticks have no reliable order. Fence bounds narrow the candidates by the
  // system-lane order the recorder vouched for: `afterSys` drops generations
  // unloaded at or before that system event, `beforeSys` drops generations
  // loaded at or after it. When two generations both fit (the hot-swap
  // boundary tick), every compatible generation is kept as a candidate.
  resolveAt(pc, time, { afterSys = null, beforeSys = null } = {}) {
    const matches = [];
    for (const record of this.#history.values()) {
      if (time < record.loadNs) continue;
      if (record.unloadNs !== null && time > record.unloadNs) continue;
      if (afterSys !== null) {
        const unloadSys = this.#unloadSys.get(record.instance);
        if (unloadSys !== null && unloadSys !== undefined && unloadSys <= afterSys) continue;
      }
      if (beforeSys !== null && this.#loadSys.get(record.instance) >= beforeSys) continue;
      if (!record.ranges.some(range => range.start <= pc && pc < range.end)) continue;
      matches.push(record);
    }
    if (matches.length === 0) return { status: 'unmapped' };
    if (matches.length > 1) {
      return {
        status: 'contested',
        count: matches.length,
        candidates: matches.slice(0, 12).map(record => this.#candidateAt(record, pc)),
      };
    }
    const [record] = matches;
    const artifact = this.artifacts.get(record.digest);
    const offset = pc - record.bias;
    return {
      instance: record.instance,
      artifact: record.digest,
      component: record.component,
      offset: addressText(offset),
      ...this.#symbolize(artifact, offset),
    };
  }

  #candidateAt(record, pc) {
    const artifact = this.artifacts.get(record.digest);
    const offset = pc - record.bias;
    const found = symbolsAt(artifact.image, offset);
    const describe = ({ name, start, end }) => ({
      name,
      start: addressText(start),
      end: addressText(end),
    });
    return {
      instance: record.instance,
      artifact: record.digest,
      component: record.component,
      offset: addressText(offset),
      symbol: found.length === 1 ? describe(found[0]) : null,
    };
  }

  generation(instance) {
    const record = this.#history.get(instance);
    if (!record) return null;
    return {
      instance,
      unloadNs: record.unloadNs,
      unloadSeq: record.unloadSeq,
      unloadSys: this.#unloadSys.get(instance) ?? null,
    };
  }

  records() {
    return [...this.#history.values()].map(record => ({
      ...record,
      bias: addressText(record.bias),
      loadNs: record.loadNs.toString(),
      unloadNs: record.unloadNs?.toString() ?? null,
      ranges: record.ranges.map(range => ({
        start: addressText(range.start),
        end: addressText(range.end),
      })),
    }));
  }
}
