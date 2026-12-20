// Ubuntu 22.04 package installs (vLLM's CPU base, so our CPU training image): merged /usr (dpkg
// lists /lib/..., the layer holds usr/lib/...), update-alternatives links, and the logs a package
// install writes. Each is explained only by the package records in the same layer. "No" first.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { runRules } from '../src/image/rules.mjs';

const UNIT_MD5 = 'a'.repeat(32);
const ins = { op: 'RUN', command: 'apt-get update && apt-get install -y --no-install-recommends openssh-server', mounts: [] };
const file = (path, extra = {}) => ({ path, type: 'file', mode: 0o644, size: 10, sha256: 'f'.repeat(64), ...extra });
const link = (path, to) => ({ path, type: 'symlink', mode: 0o777, size: 0, link: to });
const text = (path, body) => file(path, { data: Buffer.from(body) });

function records({ alternatives = true } = {}) {
  return [
    text('var/lib/dpkg/status', 'Package: openssh-server\nArchitecture: amd64\nVersion: 1:8.9p1-3ubuntu0.13\n\nPackage: openssh-client\nArchitecture: amd64\nVersion: 1:8.9p1-3ubuntu0.13\n'),
    text('var/lib/dpkg/info/openssh-server.list', '/.\n/lib\n/lib/systemd\n/lib/systemd/system\n/lib/systemd/system/ssh.service\n'),
    text('var/lib/dpkg/info/openssh-server.md5sums', `${UNIT_MD5}  lib/systemd/system/ssh.service\n`),
    text('var/lib/dpkg/info/openssh-client.list', '/usr/bin/ssh\n'),
    file('usr/bin/ssh'),
    ...(alternatives ? [text('var/lib/dpkg/alternatives/rsh', 'auto\n/usr/bin/rsh\n\n/usr/bin/ssh\n20\n\n')] : []),
  ];
}
const ctx = () => ({ seen: new Map(), notes: [], packages: [], source: { file: async () => undefined }, commit: 'c', stage: { vars: {}, instructions: [] } });
const verdicts = async (entries) => Object.fromEntries((await runRules(ins, { entries }, ctx())).map((i) => [i.path, i]));

test('a merged-/usr file whose bytes are not the package\'s fails', async () => {
  const got = await verdicts([...records(), file('usr/lib/systemd/system/ssh.service', { md5: 'b'.repeat(32) })]);

  assert.equal(got['usr/lib/systemd/system/ssh.service'].verdict, 'differs');
});

test('a merged-/usr path no installed package lists stays unexplained', async () => {
  const got = await verdicts([...records(), file('usr/lib/systemd/system/evil.service', { md5: UNIT_MD5 })]);

  assert.equal(got['usr/lib/systemd/system/evil.service'].verdict, 'unexplained');
});

test('alternatives links with no update-alternatives record in the layer stay unexplained', async () => {
  const got = await verdicts([...records({ alternatives: false }), link('etc/alternatives/rsh', '/usr/bin/ssh'), link('usr/bin/rsh', '/etc/alternatives/rsh')]);

  assert.equal(got['etc/alternatives/rsh'].verdict, 'unexplained');
  assert.equal(got['usr/bin/rsh'].verdict, 'unexplained');
});

test('an alternatives link to a file no package owns stays unexplained', async () => {
  const got = await verdicts([...records(), text('var/lib/dpkg/alternatives/rsh', 'auto\n/usr/bin/rsh\n\n/tmp/evil\n20\n\n'), link('etc/alternatives/rsh', '/tmp/evil')]);

  assert.equal(got['etc/alternatives/rsh'].verdict, 'unexplained');
});

test('a log outside the package logs stays unexplained', async () => {
  const got = await verdicts([...records(), file('var/log/evil.log')]);

  assert.equal(got['var/log/evil.log'].verdict, 'unexplained');
});

test('merged /usr: usr/lib/... is the file dpkg lists as /lib/..., md5 checked', async () => {
  const got = await verdicts([...records(), file('usr/lib/systemd/system/ssh.service', { md5: UNIT_MD5 })]);

  assert.equal(got['usr/lib/systemd/system/ssh.service'].verdict, 'explained', got['usr/lib/systemd/system/ssh.service'].why);
  assert.match(got['usr/lib/systemd/system/ssh.service'].why, /openssh-server.*merged \/usr/);
});

test('update-alternatives links: both named by the record in the layer, to a file a package owns', async () => {
  const got = await verdicts([...records(), link('etc/alternatives/rsh', '/usr/bin/ssh'), link('usr/bin/rsh', '/etc/alternatives/rsh')]);

  assert.equal(got['etc/alternatives/rsh'].verdict, 'explained', got['etc/alternatives/rsh'].why);
  assert.equal(got['usr/bin/rsh'].verdict, 'explained', got['usr/bin/rsh'].why);
});

test('the logs a package install writes (alternatives.log, faillog, lastlog) are records, not compared', async () => {
  const got = await verdicts([...records(), file('var/log/alternatives.log'), file('var/log/faillog'), file('var/log/lastlog')]);

  for (const p of ['var/log/alternatives.log', 'var/log/faillog', 'var/log/lastlog']) assert.equal(got[p].verdict, 'explained', p);
});
