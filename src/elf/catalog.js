import { constants } from 'node:fs';
import { open } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { requireEvidence } from '../errors.js';
import { sha256, SHA256 } from '../capture/wire.js';
import { readElf } from './image.js';

const MAX_CATALOG_BYTES = 256 * 1024;
const MAX_ARTIFACT_BYTES = 16 * 1024 * 1024;
const MAX_CATALOG_ARTIFACT_BYTES = 128 * 1024 * 1024;
const MAX_ARTIFACTS = 128;
export const COMPONENT = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/u;
const ARTIFACT_FILE = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/u;

export async function readBoundedFile(path, maxBytes) {
  const flags = constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0);
  const handle = await open(path, flags);
  try {
    const info = await handle.stat();
    requireEvidence(info.isFile(), 'FILE_TYPE', 'Expected a regular local file');
    requireEvidence(info.size <= maxBytes, 'FILE_SIZE', 'Local file exceeds its size limit');
    const bytes = Buffer.alloc(info.size);
    let cursor = 0;
    while (cursor < bytes.length) {
      const { bytesRead } = await handle.read(bytes, cursor, bytes.length - cursor, cursor);
      requireEvidence(bytesRead > 0, 'FILE_CHANGED', 'File shrank while being read');
      cursor += bytesRead;
    }
    const extra = Buffer.alloc(1);
    const { bytesRead } = await handle.read(extra, 0, 1, cursor);
    requireEvidence(bytesRead === 0, 'FILE_CHANGED', 'File grew while being read');
    return bytes;
  } finally {
    await handle.close();
  }
}

function parseCatalog(bytes) {
  const decoder = new TextDecoder('utf-8', { fatal: true });
  let body;
  try {
    body = JSON.parse(decoder.decode(bytes));
  } catch {
    requireEvidence(false, 'CATALOG_JSON', 'Cannot read catalog as UTF-8 JSON');
  }
  requireEvidence(
    body?.version === 1 && Array.isArray(body.artifacts) && body.artifacts.length <= MAX_ARTIFACTS,
    'CATALOG', 'Expected a version 1 artifact list within its size limit',
  );
  return body.artifacts;
}

export async function loadCatalog(path) {
  const raw = await readBoundedFile(path, MAX_CATALOG_BYTES);
  const entries = parseCatalog(raw);
  const artifacts = new Map();
  let totalBytes = 0;
  for (const entry of entries) {
    requireEvidence(
      entry && typeof entry.sha256 === 'string' && SHA256.test(entry.sha256)
        && typeof entry.component === 'string' && COMPONENT.test(entry.component)
        && typeof entry.file === 'string' && ARTIFACT_FILE.test(entry.file),
      'CATALOG_ENTRY', 'Invalid artifact digest, component or adjacent filename',
    );
    requireEvidence(
      !artifacts.has(entry.sha256), 'CATALOG_DUPLICATE', 'Artifact digest is listed twice',
      { artifact: entry.sha256 },
    );
    const bytes = await readBoundedFile(join(dirname(path), entry.file), MAX_ARTIFACT_BYTES);
    totalBytes += bytes.length;
    requireEvidence(totalBytes <= MAX_CATALOG_ARTIFACT_BYTES, 'CATALOG_SIZE', 'Total artifact bytes exceed catalog limit');
    requireEvidence(
      sha256(bytes) === entry.sha256, 'ARTIFACT_DIGEST', 'ELF bytes differ from catalog digest',
      { artifact: entry.sha256 },
    );
    const image = readElf(bytes);
    artifacts.set(entry.sha256, {
      digest: entry.sha256,
      component: entry.component,
      size: bytes.length,
      image,
    });
  }
  return artifacts;
}
