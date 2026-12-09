import { randomUUID } from 'node:crypto';
import { link, mkdir, open, readdir, unlink } from 'node:fs/promises';
import { join } from 'node:path';
import { sha256, SESSION_ID, SHA256 } from '../capture/wire.js';
import { readBoundedFile } from '../elf/catalog.js';
import { requireEvidence } from '../errors.js';

const MAX_REPORT_BYTES = 192 * 1024 * 1024;
const ARCHIVE_FORMAT = 'lensline-report-v1';

function indexOfReport(root, session) {
  requireEvidence(typeof session === 'string' && SESSION_ID.test(session), 'SESSION', 'Invalid archive session identifier');
  return join(root, session + '.json');
}

function jsonBytes(value) {
  return Buffer.from(JSON.stringify(value) + '\n', 'utf8');
}

function envelope(report) {
  const reportBytes = jsonBytes(report);
  requireEvidence(reportBytes.length < MAX_REPORT_BYTES, 'REPORT_SIZE', 'Report exceeds archive limit');
  const digest = sha256(reportBytes);
  const prefix = Buffer.from('{"format":"' + ARCHIVE_FORMAT + '","digest":"' + digest + '","report":');
  const suffix = Buffer.from('}\n');
  const bytes = Buffer.concat([prefix, reportBytes.subarray(0, -1), suffix]);
  requireEvidence(bytes.length <= MAX_REPORT_BYTES, 'REPORT_SIZE', 'Report exceeds archive limit');
  return { bytes, digest };
}

function parseEnvelope(bytes, session) {
  let item;
  try {
    item = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
  } catch {
    requireEvidence(false, 'ARCHIVE_FORMAT', 'Cannot decode archived report as UTF-8 JSON');
  }
  requireEvidence(
    item?.format === ARCHIVE_FORMAT && typeof item.digest === 'string' && SHA256.test(item.digest)
      && item.report?.evidence?.session === session
      && typeof item.report?.workload === 'string'
      && Array.isArray(item.report.mappings) && Array.isArray(item.report.calls)
      && Array.isArray(item.report.metrics) && Array.isArray(item.report.diagnostics)
      && Array.isArray(item.report.lanes),
    'ARCHIVE_FORMAT', 'Invalid snapshot envelope or session mismatch',
  );
  const encoded = envelope(item.report);
  requireEvidence(
    item.digest === encoded.digest && bytes.equals(encoded.bytes),
    'ARCHIVE_DIGEST', 'Archived report failed its integrity check',
  );
  return item;
}

async function syncDirectory(root) {
  if (process.platform === 'win32') return;
  const directory = await open(root, 'r');
  try {
    await directory.sync();
  } finally {
    await directory.close();
  }
}

export class Archive {
  constructor(root) {
    this.root = root;
  }

  async read(session) {
    const path = indexOfReport(this.root, session);
    return parseEnvelope(await readBoundedFile(path, MAX_REPORT_BYTES), session);
  }

  async store(report) {
    const session = report.evidence.session;
    const path = indexOfReport(this.root, session);
    const { bytes, digest } = envelope(report);
    await mkdir(this.root, { recursive: true });
    const staged = join(this.root, '.' + session + '-' + randomUUID() + '.tmp');
    const pending = await open(staged, 'wx', 0o600);
    try {
      try {
        await pending.writeFile(bytes);
        await pending.sync();
      } finally {
        await pending.close();
      }
      try {
        await link(staged, path);
      } catch (error) {
        if (error.code !== 'EEXIST') throw error;
        const prior = await this.read(session);
        requireEvidence(
          prior.digest === digest,
          'SESSION_COLLISION', 'Session already has a different sealed report',
          { session },
        );
        await syncDirectory(this.root);
        return { session, digest, reused: true };
      }
      await syncDirectory(this.root);
      return { session, digest, reused: false };
    } finally {
      await unlink(staged);
    }
  }

  async list() {
    let entries;
    try {
      entries = await readdir(this.root, { withFileTypes: true });
    } catch (error) {
      if (error.code === 'ENOENT') return [];
      throw error;
    }
    const names = [];
    for (const entry of entries) {
      const session = entry.name.slice(0, -5);
      if (entry.isFile() && entry.name.endsWith('.json') && SESSION_ID.test(session)) {
        names.push(session);
      }
    }
    return names.sort();
  }
}
