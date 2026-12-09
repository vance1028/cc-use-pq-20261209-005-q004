import { requireEvidence } from '../errors.js';

export function summaryOf({ report, digest }) {
  const { workload, evidence, counts, coverage, lanes, mappings, metrics } = report;
  return {
    digest,
    workload,
    evidence,
    counts,
    coverage,
    lanes,
    mappingCount: mappings.length,
    metrics,
  };
}

function pageStart(rows, after, getSeq) {
  let left = 0;
  let right = rows.length;
  while (left < right) {
    const middle = Math.floor((left + right) / 2);
    if (getSeq(rows[middle]) <= after) left = middle + 1;
    else right = middle;
  }
  return left;
}

export function pageOf({ report, digest }, view, { lane, after = 0, limit = 50 } = {}) {
  requireEvidence(
    Number.isSafeInteger(after) && after >= 0 && Number.isSafeInteger(limit) && limit >= 1 && limit <= 500,
    'QUERY', 'Invalid page cursor or result limit',
  );
  requireEvidence(
    lane === undefined || (Number.isInteger(lane) && lane >= 1 && lane <= 0xffff),
    'QUERY', 'Invalid lane filter',
  );
  requireEvidence(
    ['calls', 'mappings', 'diagnostics'].includes(view) && (view !== 'mappings' || lane === undefined),
    'QUERY', 'Invalid archive view or lane filter',
  );
  const getSeq = view === 'calls' ? row => row.entrySeq
    : view === 'mappings' ? row => row.loadSeq : row => row.seq;
  const source = report[view];
  const result = [];
  let nextAfter = null;
  for (let i = pageStart(source, after, getSeq); i < source.length; i += 1) {
    const row = source[i];
    if (lane !== undefined && row.lane !== lane) continue;
    if (result.length >= limit && getSeq(row) !== getSeq(result.at(-1))) {
      nextAfter = getSeq(result.at(-1));
      break;
    }
    result.push(row);
  }
  return {
    session: report.evidence.session,
    digest,
    view,
    ...(lane === undefined ? {} : { lane }),
    nextAfter,
    items: result,
  };
}
