import assert from 'node:assert/strict';
import { execFile, execFileSync } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { test } from 'node:test';
import { compileWorkload, insertLoss, recordWorkload } from './fixtures/native-workload.js';

const launch = promisify(execFile);
const a = '58'.repeat(16);
const b = '69'.repeat(16);

function args(root, entry, ...rest) {
  return ['src/main.js', entry, '--store', join(root, 'archive'), ...rest];
}

function invoke(root, entry, ...rest) {
  return JSON.parse(execFileSync(process.execPath, args(root, entry, ...rest), { encoding: 'utf8' }));
}

function options(recorded) {
  return ['--capture', recorded.capture, '--catalog', recorded.catalog, '--workload', recorded.workload];
}

test('native runs cross artifact identity, relocation, nested timing and archive comparison', async t => {
  const root = await mkdtemp(join(tmpdir(), 'lensline-native-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const workload = await compileWorkload(root);
  const first = await recordWorkload(root, workload, 0, a);
  const second = await recordWorkload(root, workload, 1, b);
  assert.deepEqual(first.values, [108, 108]);
  assert.deepEqual(second.values, [116, 116]);

  const contenders = await Promise.all([
    launch(process.execPath, args(root, 'ingest', ...options(first))),
    launch(process.execPath, args(root, 'ingest', ...options(first))),
  ]);
  const receipts = contenders.map(row => JSON.parse(row.stdout));
  assert.equal(receipts.filter(row => row.reused).length, 1);
  assert.equal(receipts[0].digest, receipts[1].digest);
  assert.equal(invoke(root, 'ingest', ...options(second)).reused, false);

  const oldReport = invoke(root, 'show', '--session', a);
  assert.deepEqual(oldReport.counts, {
    calls: 8, complete: 8, incomplete: 0, unresolved: 0, unresolvedComplete: 0,
  });
  assert.equal(oldReport.mappingCount, 1);
  assert.equal(oldReport.coverage.state, 'complete');
  assert.equal(oldReport.digest, receipts[0].digest);
  const verified = invoke(root, 'verify', '--session', a, '--expect', oldReport.digest,
    '--capture', first.capture, '--catalog', first.catalog);
  assert.equal(verified.status, 'verified-replay');
  assert.deepEqual(verified.artifacts.map(row => row.digest), [workload.variants[0].digest]);
  const wrongReceipt = launch(process.execPath, args(root, 'verify', '--session', a, '--expect', 'd'.repeat(64)));
  await assert.rejects(wrongReceipt, error => JSON.parse(error.stderr).code === 'AUDIT_RECEIPT');
  const differentOriginal = launch(process.execPath, args(root, 'verify', '--session', a,
    '--capture', second.capture, '--catalog', second.catalog));
  await assert.rejects(differentOriginal, error => JSON.parse(error.stderr).code === 'AUDIT_SESSION');
  const comparisons = invoke(root, 'compare', '--baseline', a, '--candidate', b);
  assert.deepEqual(comparisons.groups.map(row => [row.symbol, row.status]), [
    ['calibrate', 'comparable'],
    ['collect_mean', 'comparable'],
  ]);
  assert.ok(comparisons.groups.every(row => row.before[0].artifact !== row.after[0].artifact));

  const mappings = invoke(root, 'read', '--session', a, '--view', 'mappings').items;
  const frames = invoke(root, 'read', '--session', a, '--view', 'calls').items;
  assert.equal(BigInt(mappings[0].bias), first.events[0].bias);
  assert.equal(mappings[0].unloadSeq, first.events.length);
  for (const frame of frames) {
    assert.equal(BigInt(frame.pc) - BigInt(mappings[0].bias), BigInt(frame.resolution.offset));
    assert.equal(BigInt(frame.resolution.offset), BigInt(frame.resolution.symbol.start));
  }
  const parent = frames.find(row => row.call === 10);
  const children = frames.filter(row => row.parentSeq === parent.entrySeq);
  assert.equal(children.length, 3);
  const elapsed = children.reduce((sum, row) => sum + BigInt(row.inclusiveNs), 0n);
  assert.equal(BigInt(parent.exclusiveNs), BigInt(parent.inclusiveNs) - elapsed);
});

test('invalid whole capture is invisible and an explicit hole keeps later evidence queryable', async t => {
  const root = await mkdtemp(join(tmpdir(), 'lensline-loss-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const workload = await compileWorkload(root);
  const first = await recordWorkload(root, workload, 0, a);
  const partial = await recordWorkload(root, workload, 1, b, insertLoss);
  const original = await readFile(partial.capture);
  await writeFile(partial.capture, original.subarray(0, original.length - 7));
  const failed = launch(process.execPath, args(root, 'ingest', ...options(partial)));
  await assert.rejects(failed, error => {
    assert.equal(error.code, 1);
    assert.equal(JSON.parse(error.stderr).code, 'TRUNCATED');
    return true;
  });
  assert.deepEqual(invoke(root, 'list').sessions, []);
  invoke(root, 'ingest', ...options(first));
  await writeFile(partial.capture, original);
  const receipt = invoke(root, 'ingest', ...options(partial));
  assert.equal(receipt.coverage.state, 'qualified');
  assert.equal(receipt.counts.incomplete, 2);
  const loss = invoke(root, 'read', '--session', b, '--view', 'diagnostics', '--lane', '1');
  assert.ok(loss.items.some(row => row.code === 'reported-loss' && row.dropped === 3));
  const rows = invoke(root, 'read', '--session', b, '--view', 'calls').items;
  assert.ok(rows.some(row => row.call === 10 && row.status === 'capture-loss'));
  assert.ok(rows.some(row => row.call === 20 && row.status === 'complete' && row.epoch === 1));
  assert.ok(invoke(root, 'compare', '--baseline', a, '--candidate', b).groups
    .every(row => row.status === 'evidence-limited' && !row.meanInclusiveDelta));
});
