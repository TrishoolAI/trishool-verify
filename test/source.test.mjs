// The repository source: GitHub (public repo over HTTPS) and a local git clone.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { githubSource, gitSource } from '../src/image/source.mjs';

const FULL = 'f'.repeat(40);

function fakeGithub() {
  return async (url) => {
    if (url === 'https://api.github.com/repos/TrishoolAI/trishool-miner/commits/fffffff') return Response.json({ sha: FULL });
    if (url === `https://raw.githubusercontent.com/TrishoolAI/trishool-miner/${FULL}/image/a.Dockerfile`) return new Response('FROM x\n');
    if (url === `https://api.github.com/repos/TrishoolAI/trishool-miner/git/trees/${FULL}?recursive=1`) {
      return Response.json({ tree: [{ path: 'src', type: 'tree' }, { path: 'src/a.py', type: 'blob' }, { path: 'srcx/b.py', type: 'blob' }] });
    }
    return new Response('', { status: 404 });
  };
}

test('GitHub: a short commit resolves to the full one; files and folders at that commit', async () => {
  const source = githubSource(undefined, { fetch: fakeGithub() });

  assert.equal(await source.resolve('fffffff'), FULL);
  assert.equal((await source.file(FULL, 'image/a.Dockerfile')).toString(), 'FROM x\n');
  assert.equal(await source.file(FULL, 'nope'), undefined);
  assert.deepEqual(await source.list(FULL, 'src'), ['src/a.py']);
});

test('git: a folder is not a file; an unknown commit says to fetch', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'tv-git-'));
  mkdirSync(join(dir, 'image'));
  writeFileSync(join(dir, 'image', 'engine.Dockerfile'), 'FROM x\n');
  const git = (...args) => execFileSync('git', ['-C', dir, '-c', 'user.name=t', '-c', 'user.email=t@t', '-c', 'commit.gpgsign=false', ...args], { stdio: 'ignore' });
  git('init', '-q');
  git('add', '.');
  git('commit', '-q', '-m', 'x');
  const source = gitSource(dir);
  const head = await source.resolve('HEAD');

  assert.equal(await source.file(head, 'image'), undefined);
  assert.equal((await source.file(head, 'image/engine.Dockerfile')).toString(), 'FROM x\n');
  assert.deepEqual(await source.list(head, 'image'), ['image/engine.Dockerfile']);
  await assert.rejects(source.resolve('0'.repeat(40)), /git fetch/);
});
