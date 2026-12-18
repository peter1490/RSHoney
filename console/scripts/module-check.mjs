#!/usr/bin/env node
/**
 * Checks one module folder only: `npm run check:module -- <module>`.
 *
 * Runs the folder's tests, lints its files and reports the type errors located in it (the type
 * check itself covers the whole project, as TypeScript must; only this folder's errors fail).
 * Exit code 0 when all three are clean.
 */
import { spawnSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
const id = process.argv[2] ?? '';
if (!/^[a-z][a-z0-9-]*$/.test(id)) {
  console.error('usage: npm run check:module -- <module id>   (a folder of src/modules/)');
  process.exit(2);
}
const folder = `src/modules/${id}`;
if (!existsSync(`${root}${folder}`)) {
  console.error(`${folder} does not exist`);
  process.exit(2);
}

const run = (cmd, args) =>
  spawnSync(cmd, args, { cwd: root, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
let failed = false;

const tests = run('npx', ['vitest', 'run', '--passWithNoTests', folder]);
process.stdout.write(
  tests.stdout
    .split('\n')
    .filter((l) => /Test Files|Tests |FAIL|×/.test(l))
    .join('\n') + '\n',
);
if (tests.status !== 0) {
  failed = true;
  process.stdout.write(tests.stderr);
}

const lint = run('npx', ['eslint', '--max-warnings=0', folder]);
process.stdout.write(lint.stdout || `eslint: ${folder} clean\n`);
if (lint.status !== 0) failed = true;

const types = run('npx', ['tsc', '-b', '--noEmit', '--pretty', 'false']);
const mine = `${types.stdout}${types.stderr}`.split('\n').filter((l) => l.startsWith(`${folder}/`));
process.stdout.write(mine.length ? `${mine.join('\n')}\n` : `tsc: no type error in ${folder}\n`);
if (mine.length) failed = true;

process.exit(failed ? 1 : 0);
