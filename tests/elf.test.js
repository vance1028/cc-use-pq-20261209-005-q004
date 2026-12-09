import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtemp, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, test } from 'node:test';
import { readElf, indexSymbols, symbolsAt } from '../src/elf/image.js';
import { loadCatalog } from '../src/elf/catalog.js';
import { sha256 } from '../src/capture/wire.js';
import { compileWorkload } from './fixtures/native-workload.js';

let root;
let workload;
let artifact;
let bytes;

before(async () => {
  root = await mkdtemp(join(tmpdir(), 'lensline-elf-'));
  workload = await compileWorkload(root);
  artifact = workload.variants[0];
  bytes = await readFile(artifact.file);
});
after(async () => {
  if (root) await rm(root, { recursive: true, force: true });
});

test('native dynamic and local symbols agree with nm and use half-open bounds', () => {
  const image = readElf(bytes);
  assert.equal(image.type, 'shared');
  const words = execFileSync('nm', ['-S', '--defined-only', artifact.file], {
    encoding: 'utf8',
  }).split('\n');
  for (const name of ['calibrate', 'collect_mean']) {
    const reference = words.find(line => line.endsWith(' ' + name));
    assert.ok(reference, name);
    const [startText, lengthText] = reference.trim().split(/\s+/u);
    const start = BigInt('0x' + startText);
    const end = start + BigInt('0x' + lengthText);
    assert.deepEqual(symbolsAt(image, start), [{ name, start, end }]);
    assert.deepEqual(symbolsAt(image, end - 1n), [{ name, start, end }]);
    assert.ok(!symbolsAt(image, end).some(row => row.name === name));
    assert.ok(image.ranges.some(range => range.start <= start && range.end >= end));
  }
});

test('empty section table still gives executable ranges but no invented symbols', () => {
  const trimmed = Buffer.from(bytes);
  trimmed.writeBigUInt64LE(0n, 40);
  trimmed.writeUInt16LE(0, 60);
  trimmed.writeUInt16LE(0, 62);
  const original = readElf(bytes);
  const image = readElf(trimmed);
  assert.deepEqual(image.ranges, original.ranges);
  assert.deepEqual(symbolsAt(image, original.symbols[0].start), []);
});

test('overlapping symbol ranges retain all real candidates', () => {
  const descriptions = [
    { name: 'outer', start: 100n, end: 175n },
    { name: 'middle', start: 110n, end: 120n },
    { name: 'twin', start: 160n, end: 175n },
    { name: 'tail', start: 175n, end: 180n },
  ];
  const image = { symbols: indexSymbols(descriptions) };
  assert.deepEqual(symbolsAt(image, 111n).map(row => row.name), ['outer', 'middle']);
  assert.deepEqual(symbolsAt(image, 162n).map(row => row.name), ['outer', 'twin']);
  assert.deepEqual(symbolsAt(image, 175n).map(row => row.name), ['tail']);
  assert.deepEqual(symbolsAt(image, 180n), []);
});

test('outer ELF offsets and identities must be valid before parsing tables', () => {
  const invalidHeader = [
    target => target.writeUInt8(1, 4),
    target => target.writeUInt8(2, 5),
    target => target.writeUInt16LE(183, 18),
    target => target.writeBigUInt64LE(BigInt(target.length), 32),
    target => target.writeBigUInt64LE(BigInt(target.length - 8), 40),
    target => target.writeUInt16LE(0xfffe, 60),
  ];
  for (const mutate of invalidHeader) {
    const invalid = Buffer.from(bytes);
    mutate(invalid);
    assert.throws(() => readElf(invalid), { code: 'ELF' });
  }
  assert.throws(() => readElf(bytes.subarray(0, 63)), { code: 'ELF' });
});

test('catalog identity comes from file bytes and is independent of path ordering', async () => {
  const actual = await loadCatalog(workload.catalog);
  assert.deepEqual([...actual.keys()], workload.variants.map(row => row.digest));
  assert.equal(actual.get(artifact.digest).component, 'mean-probe');
  assert.equal(actual.get(artifact.digest).digest, sha256(bytes));
  assert.equal(actual.get(artifact.digest).size, bytes.length);
  const other = workload.variants[1];
  const catalog = join(root, 'wrong-digest.json');
  await writeFile(catalog, JSON.stringify({
    version: 1,
    artifacts: [{ file: other.name, component: 'mean-probe', sha256: artifact.digest }],
  }));
  await assert.rejects(loadCatalog(catalog), { code: 'ARTIFACT_DIGEST' });
});

test('catalog rejects duplicate digests, unexpected paths and file symlinks', async () => {
  const manifest = join(root, 'bad-catalog.json');
  const identity = { file: artifact.name, component: 'mean-probe', sha256: artifact.digest };
  const save = entries => writeFile(manifest, JSON.stringify({ version: 1, artifacts: entries }));
  await save([identity, { ...identity, component: 'other-probe' }]);
  await assert.rejects(loadCatalog(manifest), { code: 'CATALOG_DUPLICATE' });
  await save([{ ...identity, file: '../probe.so' }]);
  await assert.rejects(loadCatalog(manifest), { code: 'CATALOG_ENTRY' });
  await symlink(artifact.file, join(root, 'shortcut.so'));
  await save([{ ...identity, file: 'shortcut.so' }]);
  await assert.rejects(loadCatalog(manifest), { code: 'ELOOP' });
});
