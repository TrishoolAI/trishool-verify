// The command line: --help and -h print the usage and exit 0; usage errors exit 2.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const BIN = fileURLToPath(new URL('../bin/trishool-verify.mjs', import.meta.url));
const cli = (...args) => spawnSync(process.execPath, [BIN, ...args], { encoding: 'utf8' });

test('--help and -h print the usage, say no pin is needed, and exit 0', () => {
  for (const flag of ['--help', '-h']) {
    const out = cli(flag);
    assert.equal(out.status, 0, flag);
    assert.match(out.stdout, /^usage:/);
    assert.match(out.stdout, /No release pin is needed/);
    assert.match(out.stdout, /--request-sha256/);
    assert.doesNotMatch(out.stdout, /required/i);
  }
});

test('an unknown option, or --request-sha256 that is not 64 hex, is a usage error (exit 2)', () => {
  assert.equal(cli('--bogus').status, 2);
  assert.equal(cli('receipt', 'https://api.test', 'rcpt-X', '--request-sha256', 'abc').status, 2);
});

test('--help names the checks plainly, with their ids', () => {
  const out = cli('--help').stdout;
  for (const words of ['Hardware (id-1)', 'Fresh (id-2, id-3)', 'Private (id-6.mlkem)', 'Keys (id-5)', 'Code (id-4, release)', 'GPU (gpu.fresh)', 'Model (weights)', 'Rebuild (image:*)']) assert.ok(out.includes(words), words);
});
