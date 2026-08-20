// Emits the per-directory package.json markers that let Node treat
// dist/esm as ESM and dist/cjs as CommonJS regardless of the root "type" field.
import { writeFileSync, existsSync } from 'node:fs';
import { join } from 'node:path';

const targets = [
  ['dist/esm', { type: 'module' }],
  ['dist/cjs', { type: 'commonjs' }],
];

for (const [dir, content] of targets) {
  if (!existsSync(dir)) {
    throw new Error(`build output missing: ${dir}`);
  }
  writeFileSync(join(dir, 'package.json'), `${JSON.stringify(content, null, 2)}\n`);
}

console.log('dist fixup: wrote dist/esm/package.json and dist/cjs/package.json');
