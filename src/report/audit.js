import { SHA256 } from '../capture/wire.js';
import { requireEvidence } from '../errors.js';
import { analyze } from '../lab.js';

function originalArtifacts(report) {
  const byDigest = new Map();
  for (const record of report.mappings) {
    if (!byDigest.has(record.digest)) {
      byDigest.set(record.digest, {
        digest: record.digest,
        component: record.component,
        size: record.artifactSize,
        instances: 0,
      });
    }
    byDigest.get(record.digest).instances += 1;
  }
  return [...byDigest.values()].sort((a, b) =>
    a.digest < b.digest ? -1 : a.digest > b.digest ? 1 : 0,
  );
}

function inspectArchive(item) {
  const { digest, report } = item;
  const { evidence, coverage, workload } = report;
  return {
    status: 'verified-snapshot',
    session: evidence.session,
    snapshotDigest: digest,
    captureSha256: evidence.captureSha256,
    workload,
    evidenceState: coverage.state,
    artifacts: originalArtifacts(report),
  };
}

function verifyReconstruction(archived, reconstructed) {
  const expected = archived.evidence;
  const found = reconstructed.evidence;
  requireEvidence(
    found.session === expected.session,
    'AUDIT_SESSION', 'Original capture belongs to a different session',
    { expected: expected.session, found: found.session },
  );
  requireEvidence(
    found.captureSha256 === expected.captureSha256,
    'AUDIT_CAPTURE', 'Original capture differs from archived evidence',
    { expected: expected.captureSha256, found: found.captureSha256 },
  );
  const archivedArtifacts = originalArtifacts(archived);
  const checkedArtifacts = originalArtifacts(reconstructed);
  for (const [i, expectedArtifact] of archivedArtifacts.entries()) {
    const actual = checkedArtifacts[i];
    requireEvidence(
      actual?.digest === expectedArtifact.digest && actual.component === expectedArtifact.component
        && actual.size === expectedArtifact.size && actual.instances === expectedArtifact.instances,
      'AUDIT_CATALOG', 'Artifact identity or component association differs from the archived report',
      { artifact: expectedArtifact.digest, component: expectedArtifact.component },
    );
  }
  requireEvidence(
    JSON.stringify(reconstructed) === JSON.stringify(archived),
    'AUDIT_REPLAY', 'Recomputed analysis differs from the sealed snapshot',
  );
}

export async function audit(archive, session, { capture, catalog, expect } = {}) {
  requireEvidence(
    Boolean(capture) === Boolean(catalog),
    'AUDIT_ARGUMENTS', 'Original capture and catalog must be supplied together',
  );
  requireEvidence(
    expect === undefined || (typeof expect === 'string' && SHA256.test(expect)),
    'AUDIT_ARGUMENTS', 'Expected snapshot digest must be lowercase SHA-256',
  );
  const item = await archive.read(session);
  if (expect !== undefined) {
    requireEvidence(
      item.digest === expect,
      'AUDIT_RECEIPT', 'Saved receipt does not refer to this archive snapshot',
      { expected: expect, found: item.digest },
    );
  }
  const summary = inspectArchive(item);
  if (capture) {
    const rebuilt = await analyze({ capture, catalog, workload: item.report.workload });
    verifyReconstruction(item.report, rebuilt);
    summary.status = 'verified-replay';
  }
  return summary;
}
