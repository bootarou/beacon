// Emits the per-directory package.json marker that pins dist/esm as ESM,
// independently of the root "type" field.
//
// This package is ESM only: symbol-sdk, the reference implementation for
// transport-key cryptography, ships ESM only and cannot be require()d from
// CommonJS on Node < 22.12.
import { writeFileSync, existsSync } from 'node:fs';
import { join } from 'node:path';

const targets = [['dist/esm', { type: 'module' }]];

for (const [dir, content] of targets) {
  if (!existsSync(dir)) {
    throw new Error(`build output missing: ${dir}`);
  }
  writeFileSync(join(dir, 'package.json'), `${JSON.stringify(content, null, 2)}\n`);
}

console.log('dist fixup: wrote dist/esm/package.json');
