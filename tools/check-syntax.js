import { spawnSync } from 'node:child_process';
import { readdir } from 'node:fs/promises';
import { join } from 'node:path';

async function walk(parent) {
  const files = [];
  for (const item of await readdir(parent, { withFileTypes: true })) {
    const path = join(parent, item.name);
    if (item.isDirectory()) files.push(...await walk(path));
    else if (item.name.endsWith('.js')) files.push(path);
  }
  return files;
}

let total = 0;
for (const root of ['src', 'tools', 'tests']) {
  for (const path of await walk(root)) {
    const result = spawnSync(process.execPath, ['--check', path], { stdio: 'inherit' });
    if (result.error) throw result.error;
    if (result.status !== 0) process.exit(result.status ?? 1);
    total += 1;
  }
}
process.stdout.write('Validated JavaScript syntax in ' + total + ' files.\n');
