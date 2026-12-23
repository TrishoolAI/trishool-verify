// The combined run: which checks run, on what, and the one verdict. Every part is a fake here;
// each part has its own tests. "No" cases first.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { verifyBox, imagesOfCompose } from '../src/verify.mjs';
import { memoryState } from '../src/seen.mjs';
import { osOfQuote } from '../src/release.mjs';

const D = (c) => `sha256:${c.repeat(64)}`;
const COMPOSE = JSON.stringify({
  docker_compose_file: [
    'services:',
    '  "agent":',
    `    "image": "reg.test/org/trishool-agent@${D('a')}"`,
    '  engine:',
    `    image: ghcr.io/x/trishool-engine@${D('e')}`,
    '  training:',
    `    image: 'ghcr.io/x/trishool-training@${D('t')}'`,
    '  helper:',
    `    image: "reg.test/org/trishool-agent@${D('a')}"`,
  ].join('\n'),
});

const COMPOSE_HASH = createHash('sha256').update(COMPOSE).digest('hex');
// A TDX v4 quote's bytes, with MRTD and RTMR0..2 at their offsets (the rest zero).
const OS = { mrtd: '1'.repeat(96), rtmr0: '2'.repeat(96), rtmr1: '3'.repeat(96), rtmr2: '4'.repeat(96) };
const QUOTE = (() => {
  const bytes = Buffer.alloc(632);
  for (const [name, at] of Object.entries({ mrtd: 184, rtmr0: 376, rtmr1: 424, rtmr2: 472 })) Buffer.from(OS[name], 'hex').copy(bytes, at);
  return bytes.toString('hex');
})();
const published = (over = {}) => ({ name: 'box-rel-1', state: 'live', compose_hash: COMPOSE_HASH, app_compose: COMPOSE, ...OS, approved: true, retired_at: null, compose_match: 'exact', ...over });

const MANIFEST = 'b'.repeat(64);
const MODEL_RELEASE = 'mr-1';
function report({ engine = D('e'), subject = { manifest_hash: MANIFEST, model_release_id: MODEL_RELEASE }, quote = QUOTE } = {}) {
  return {
    api_version: 'aci/1',
    workload_keyset_digest: D('k'),
    attestation: {
      workload_keyset: { subject: { engine: { digest: engine }, ...subject } },
      evidence: { app_compose: COMPOSE, quote, nvidia: {} },
      source_provenance: { image_provenance: { images: [{ digest: D('a'), repo_commit: 'abc1234', dockerfile: 'image/agent.Dockerfile', build_args: null }] } },
    },
    trishool: { server_id: 'box-1' },
  };
}

const MODELS = [{ model_release_id: MODEL_RELEASE, model_id: 'm', box_manifests: [{ box_type: 'gpu-1', manifest_hash: MANIFEST }, { box_type: 'cpu', manifest_hash: 'c'.repeat(64) }] }];
const BOXES = [{ box_id: 'box-1', box_type: 'gpu-1', attestation: { pre_launch: { status: 'none', sha256: null, length: 0 } } }];
function parts({ fail = {}, engine, subject, quote, models = MODELS, boxes = BOXES, references = [published(), { compose_hash: 'c2', state: 'retired', retired_at: '2026-12-01T00:00:00Z', approved: false }, { compose_hash: null, state: 'upcoming', approved: true }], listStatus = 200 } = {}) {
  const reportOpts = { ...(subject === undefined ? { engine } : { engine, subject }), ...(quote ? { quote } : {}) };
  const calls = { images: [], gpu: 0, channel: 0 };
  const phala = ['id-1', 'id-2', 'id-3', 'id-4'].map((id) => ({ id, title: id, status: fail[id] ? 'fail' : 'pass' }));
  return {
    calls,
    fetch: async (url) => {
      if (url.includes('/v1/public/attestations')) return listStatus === 200 ? Response.json({ references, models, boxes }) : new Response('down', { status: listStatus });
      return new Response(JSON.stringify(report(reportOpts)), { headers: { 'content-type': 'application/json' } });
    },
    transcriptOf: async () => ({ lines: [...phala, { id: 'id-5', title: 'custody', status: 'skip' }, { id: 'id-6', title: 'channel', status: 'fail' }], composeHash: COMPOSE_HASH, verification: { workloadKeysetDigest: D('k') } }),
    checkChannel: async (o) => { calls.channel += 1; calls.channelCompose = o.acceptedComposeHashes; return { line: { id: 'id-6.mlkem', title: 'mlkem', status: fail.mlkem ? 'fail' : 'pass' }, evidence: {} }; },
    checkFreshGpu: async () => { calls.gpu += 1; return { id: 'gpu.fresh', title: 'gpu', status: fail.gpu ? 'fail' : 'pass' }; },
    checkKeyCustody: async () => ({ id: 'id-5', title: 'custody', status: fail.custody ? 'fail' : 'pass', evidence: {} }),
    checkImage: async (o) => { calls.images.push(o); return { image: o.ref, status: fail.image ? 'fail' : 'pass', problems: [], layers: [] }; },
  };
}

const run = (p, extra = {}) => verifyBox({ gateway: 'https://gw.test', model: 'm', apiKey: 'trsk_x', ...p, ...extra });

test('NOT VERIFIED when a Phala check fails, and nothing that leans on it passes in its place', async () => {
  const p = parts({ fail: { 'id-1': true } });

  const result = await run(p, { gpu: 'fresh' });

  assert.equal(result.verified, false);
  assert.equal(result.lines.find((l) => l.id === 'gpu.fresh').status, 'fail');
  assert.equal(p.calls.gpu, 0);
});

// A box in TDX debug mode: Hardware fails even when the quote verifies (the website's and platform's rule).
test('NOT VERIFIED when the box runs in TDX debug mode: Hardware fails in plain words, and nothing leans on it', async () => {
  const debug = Buffer.from(QUOTE, 'hex');
  debug.writeUInt16LE(4, 0);
  debug[168] |= 0x01;
  const p = parts({ quote: debug.toString('hex') });

  const result = await run(p, { gpu: 'fresh' });

  assert.equal(result.lines.find((l) => l.id === 'id-1').status, 'fail');
  assert.equal(result.lines.find((l) => l.id === 'id-1').detail, "TDX debug mode is on: the host can read the box's memory");
  assert.equal(p.calls.gpu, 0);
  assert.equal(result.verified, false);
});

test('the same quote with debug off: Hardware passes and the box verifies', async () => {
  const normal = Buffer.from(QUOTE, 'hex');
  normal.writeUInt16LE(4, 0);
  const result = await run(parts({ quote: normal.toString('hex') }), { gpu: 'fresh' });

  assert.equal(result.lines.find((l) => l.id === 'id-1').status, 'pass');
  assert.equal(result.verified, true);
});

test('NOT VERIFIED when the ML-KEM channel, the fresh GPUs, an image or key custody fails', async () => {
  for (const what of ['mlkem', 'gpu', 'image', 'custody']) {
    const result = await run(parts({ fail: { [what]: true } }), { gpu: 'fresh' });
    assert.equal(result.verified, false, what);
  }
});

test('without --accept-compose the release is followed from the published list (retired left out), and the table says so', async () => {
  const p = parts();

  const result = await run(p);

  assert.deepEqual(p.calls.channelCompose, [COMPOSE_HASH]);
  assert.match(result.notes.join(' '), /followed from Trishool's list/);
});

const line = (result, id) => result.lines.find((l) => l.id === id);

test('release: a published release with its compose text and OS measurements passes', async () => {
  const result = await run(parts());

  assert.equal(line(result, 'release').status, 'pass');
  assert.match(line(result, 'release').detail, /box-rel-1 \(\w{8}, live\)/);
  assert.equal(result.release.name, 'box-rel-1');
  assert.equal(result.verified, true);
});

test('release: a box on a retired release fails, saying it is not on the list', async () => {
  const result = await run(parts({ references: [published({ state: 'retired', retired_at: '2026-12-20T00:00:00Z' })] }));

  assert.equal(line(result, 'release').status, 'fail');
  assert.match(line(result, 'release').detail, /not on Trishool's list: taken off 2026-12-20/);
  assert.equal(result.verified, false);
});

test('release: a compose that is not published fails; id-4 is given a list it cannot match, never none', async () => {
  let pinned;
  const p = parts({ references: [published({ compose_hash: 'f'.repeat(64) })] });
  const transcriptOf = p.transcriptOf;
  p.transcriptOf = async (r, n, o) => { pinned = o.acceptedComposeHashes; return transcriptOf(r, n, o); };

  const result = await run(p);

  assert.match(line(result, 'release').detail, /is not on Trishool's list/);
  assert.equal(result.verified, false);
  const empty = parts({ references: [] });
  empty.transcriptOf = async (r, n, o) => { pinned = o.acceptedComposeHashes; return transcriptOf(r, n, o); };
  await run(empty);
  assert.equal(pinned.length, 1);
  assert.notEqual(pinned[0], COMPOSE_HASH);
});

test('release: published compose text that does not hash to the measured compose fails; none published fails "not in full"', async () => {
  const wrong = await run(parts({ references: [published({ app_compose: `${COMPOSE} ` })] }));
  assert.equal(line(wrong, 'release').status, 'fail');
  assert.match(line(wrong, 'release').detail, /not published in full: the published app_compose hashes to/);

  const none = await run(parts({ references: [published({ app_compose: null })] }));
  assert.match(line(none, 'release').detail, /release not published in full: .* no app_compose/);
});

test('release: an MRTD that differs from the published one fails, naming it', async () => {
  const result = await run(parts({ references: [published({ mrtd: '9'.repeat(96) })] }));

  assert.equal(line(result, 'release').status, 'fail');
  assert.match(line(result, 'release').detail, /OS differs from the published release: MRTD box 111111111111… ≠ published 999999999999…/);
  assert.equal(result.verified, false);
});

test('release: an unreadable list fails the release line', async () => {
  const result = await run(parts({ listStatus: 503 }));

  assert.match(line(result, 'release').detail, /could not read Trishool's list .*HTTP 503/);
  assert.equal(result.verified, false);
});

// a content match reads the same as an exact one;
// how it matched stays in --json only.
test('release: a box admitted on a content match passes with the same line as an exact match; --json keeps how', async () => {
  const result = await run(parts({ references: [published({ approved: true, compose_match: 'recipe', compose_reference: 'settings recipe 1' })] }));
  const exact = await run(parts({ references: [published({ approved: true })] }));

  assert.equal(line(result, 'release').status, 'pass');
  assert.equal(line(result, 'release').detail, line(exact, 'release').detail);
  assert.doesNotMatch(line(result, 'release').detail, /recipe|exact/i);
  assert.deepEqual([result.release.compose_match, result.release.compose_reference], ['recipe', 'settings recipe 1']);
});

// A box admitted by content: its compose is on no list, but differs from a published release's only
// in fields that release's rules leave free (the website's Code row and the platform give PASS).
const RELEASE = JSON.stringify({ ...JSON.parse(COMPOSE), name: 'release-name' });
const SCRIPTED = JSON.stringify({ ...JSON.parse(COMPOSE), name: 'release-name', pre_launch_script: 'echo ok' });
const STRICT = { free_fields: ['name', 'salt'], extra_envs: [], checked_apart: [] };
const WIDE = { free_fields: ['name', 'salt'], extra_envs: [], checked_apart: ['pre_launch_script'] };
const release = (over = {}) => published({ name: 'box-rel-2', state: 'upcoming', compose_hash: createHash('sha256').update(RELEASE).digest('hex'), app_compose: RELEASE, compose_rules: STRICT, ...over });
const pinnedBy = (p) => {
  const transcriptOf = p.transcriptOf;
  p.transcriptOf = async (r, n, o) => { p.calls.pinned = o.acceptedComposeHashes; return transcriptOf(r, n, o); };
  return p;
};

test('content: a box whose compose is on no list but differs from a published release only in free fields is VERIFIED, read the same as exact', async () => {
  const p = pinnedBy(parts({ references: [release(), { compose_hash: COMPOSE_HASH, app_compose: COMPOSE, state: 'retired', retired_at: '2026-12-23T02:52:08Z', approved: false }] }));

  const result = await run(p);

  assert.equal(line(result, 'release').status, 'pass');
  assert.match(line(result, 'release').detail, /^box-rel-2 \(\w{8}, upcoming\): the measured compose is a published release's; MRTD and RTMR0\.\.2 equal the published values$/);
  assert.doesNotMatch(line(result, 'release').detail, /recipe|exact|content/i);
  assert.ok(p.calls.pinned.includes(COMPOSE_HASH));
  assert.deepEqual(p.calls.channelCompose, p.calls.pinned);
  assert.equal(result.release.compose_match, 'recipe');
  assert.equal(result.verified, true);
});

test('content: no rules published, a retired or unapproved release, a non-free change, or a different OS: NOT VERIFIED', async () => {
  const cases = [
    release({ compose_rules: null }),
    release({ state: 'retired', retired_at: '2026-12-23T00:00:00Z' }),
    release({ approved: false }),
    release({ compose_rules: { ...STRICT, free_fields: ['salt'] } }),
  ];
  for (const reference of cases) {
    const p = pinnedBy(parts({ references: [reference] }));
    const result = await run(p);
    assert.match(line(result, 'release').detail, /is not on Trishool's list/);
    assert.ok(!p.calls.pinned.includes(COMPOSE_HASH));
    assert.equal(result.verified, false);
  }
  const os = await run(parts({ references: [release({ mrtd: '9'.repeat(96) })] }));
  assert.match(line(os, 'release').detail, /OS differs from the published release: MRTD/);
  assert.equal(os.verified, false);
});

test('content: a pre-launch script that differs from the release passes only when the published proof shows it reviewed', async () => {
  const scripted = release({ compose_hash: createHash('sha256').update(SCRIPTED).digest('hex'), app_compose: SCRIPTED, compose_rules: WIDE });
  const box = (pre_launch) => [{ box_id: 'box-1', box_type: 'gpu-1', attestation: { pre_launch } }];

  const flagged = await run(parts({ references: [scripted], boxes: box({ status: 'flagged', sha256: 'f'.repeat(64) }) }));
  const unlisted = await run(parts({ references: [scripted], boxes: [] }));
  const none = await run(parts({ references: [scripted], boxes: box({ status: 'none', sha256: null }) }));
  const strict = await run(parts({ references: [{ ...scripted, compose_rules: STRICT }], boxes: box({ status: 'none', sha256: null }) }));

  assert.match(line(flagged, 'release').detail, /pre-launch script is not one Trishool reviewed/);
  assert.equal(flagged.verified, false);
  assert.equal(unlisted.verified, false);
  assert.equal(line(none, 'release').status, 'pass');
  assert.equal(strict.verified, false);
});

test('content: --accept-compose without the box compose still fails', async () => {
  const result = await run(parts({ references: [release()] }), { acceptedComposeHashes: [release().compose_hash] });

  assert.equal(line(result, 'release').status, 'fail');
  assert.equal(result.verified, false);
});

test('--accept-compose still narrows: a published release you did not name fails, one you named passes', async () => {
  const other = parts();
  const narrowed = await run(other, { acceptedComposeHashes: ['a'.repeat(64)] });
  assert.match(line(narrowed, 'release').detail, /not in your --accept-compose list/);
  assert.deepEqual(narrowed.accepted_compose_hashes, []);
  assert.equal(narrowed.verified, false);

  const named = parts();
  const ok = await run(named, { acceptedComposeHashes: [COMPOSE_HASH] });
  assert.equal(ok.verified, true);
  assert.deepEqual(named.calls.channelCompose, [COMPOSE_HASH]);
  assert.match(ok.notes.join(' '), /narrowed by your --accept-compose/);
});

test('first-seen release: images run under --no-images and the pass is remembered; the next quick run skips them', async () => {
  const state = memoryState();
  const first = parts();
  const one = await run(first, { images: false, state });

  assert.equal(first.calls.images.length, 3);
  assert.equal(one.images_forced, true);
  assert.deepEqual(one.new_release, { compose_hash: COMPOSE_HASH, name: 'box-rel-1', images: 'pass', forced: true });
  assert.ok(state.composes[COMPOSE_HASH].images.length === 3);
  assert.equal(one.verified, true);

  const second = parts();
  const two = await run(second, { images: false, state });
  assert.equal(second.calls.images.length, 0);
  assert.equal(two.new_release, undefined);
  assert.match(two.notes.join(' '), /not re-run \(--no-images\): box-rel-1/);
  assert.equal(two.verified, true);
});

test('a seen release with an image the state file has not seen (keyset engine) runs the images again', async () => {
  const state = memoryState();
  await run(parts(), { images: false, state });
  const p = parts({ engine: D('f') });

  await run(p, { images: false, state });

  assert.equal(p.calls.images.length, 4);
});

test('a failing image check is not remembered: the next --no-images run checks again', async () => {
  const state = memoryState();
  const one = await run(parts({ fail: { image: true } }), { images: false, state });
  assert.equal(one.new_release.images, 'fail');
  assert.equal(state.composes[COMPOSE_HASH], undefined);
  assert.equal(one.verified, false);

  const p = parts();
  await run(p, { images: false, state });
  assert.equal(p.calls.images.length, 3);
});

test('quotes: MRTD and RTMR0..2 are read at the TDX v4 offsets', () => {
  assert.deepEqual(osOfQuote(QUOTE), OS);
});

test('the images checked are the measured compose\'s, once each; training is built on the compose\'s engine', async () => {
  const p = parts();

  await run(p);

  const refs = p.calls.images.map((o) => o.ref);
  assert.deepEqual(refs, [`reg.test/org/trishool-agent@${D('a')}`, `ghcr.io/x/trishool-engine@${D('e')}`, `ghcr.io/x/trishool-training@${D('t')}`]);
  assert.equal(p.calls.images[0].commit, 'abc1234');
  assert.equal(p.calls.images[2].buildArgs.ENGINE_IMAGE, `ghcr.io/x/trishool-engine@${D('e')}`);
});

test('an engine the keyset names apart from the compose\'s is checked too', async () => {
  const p = parts({ engine: D('f') });

  await run(p);

  assert.ok(p.calls.images.some((o) => o.ref === `ghcr.io/x/trishool-engine@${D('f')}`));
});

test('VERIFIED when everything passes; id-5 is ours (key custody), counted, in place of Phala\'s skip', async () => {
  const result = await run(parts(), { gpu: 'fresh' });

  assert.equal(result.verified, true);
  assert.deepEqual(result.lines.filter((l) => l.id === 'id-5').map((l) => [l.status, l.by]), [['pass', 'trishool-verify']]);
  assert.ok(result.lines.some((l) => l.id === 'gpu.fresh'));
});

test('reads every image line of a compose, quoted or not', () => {
  assert.deepEqual(imagesOfCompose(COMPOSE), [`reg.test/org/trishool-agent@${D('a')}`, `ghcr.io/x/trishool-engine@${D('e')}`, `ghcr.io/x/trishool-training@${D('t')}`]);
});

test('a saved report is checked without the gateway; the live channel check is shown as not run', async () => {
  const p = parts();
  const fetch = async (url) => {
    if (url.includes('/v1/aci/attestation')) throw new Error('must not fetch a report');
    return p.fetch(url);
  };

  const result = await run({ ...p, fetch }, { savedReport: report(), nonce: 'a'.repeat(64), gpu: 'fresh' });

  assert.equal(result.lines.find((l) => l.id === 'id-6.mlkem').status, 'skip');
  assert.equal(p.calls.channel, 0);
  assert.equal(result.saved_report, true);
  assert.equal(result.verified, true);
});

test('a saved report without its nonce is refused', async () => {
  await assert.rejects(run(parts(), { savedReport: report() }), /nonce/);
});

test('VERIFIED on a CPU box: gpu.fresh n/a does not count against the verdict', async () => {
  const p = parts();
  p.checkFreshGpu = async () => ({ id: 'gpu.fresh', title: 'gpu', status: 'n/a', detail: 'CPU box' });

  const result = await run(p, { gpu: 'fresh' });

  assert.equal(result.lines.find((l) => l.id === 'gpu.fresh').status, 'n/a');
  assert.equal(result.verified, true);
});

test('every line has its plain name, and the lines come in the website\'s order (Hardware first, Rebuild last)', async () => {
  const result = await run(parts(), { gpu: 'fresh' });

  assert.ok(result.lines.every((l) => typeof l.name === 'string' && l.name.length > 0));
  assert.deepEqual(result.lines.map((l) => l.id).slice(0, 9), ['id-1', 'id-2', 'id-3', 'id-6.mlkem', 'id-6', 'id-5', 'id-4', 'release', 'pre-launch']);
  assert.deepEqual(result.lines.map((l) => l.name).slice(0, 11), ['Hardware', 'Fresh', 'Fresh', 'Private', 'Private', 'Keys', 'Code', 'Code', 'Code', 'GPU', 'Model']);
  assert.ok(result.lines.slice(11).every((l) => l.name === 'Rebuild'));
});

// Model (weights), as the website's Check now Model row: the weights hash in the proven keyset
// (subject.manifest_hash) = the published manifest for the keyset's model release and this box's type.

test('Model: the proof\'s weights hash is the published one for this box type: PASS, after GPU', async () => {
  const result = await run(parts(), { gpu: 'fresh' });

  const model = line(result, 'weights');
  assert.equal(model.status, 'pass');
  assert.equal(model.name, 'Model');
  assert.match(model.detail, /bbbbbbbbbbbb… = the published manifest for m on gpu-1/);
  assert.equal(result.lines.indexOf(model), result.lines.findIndex((l) => l.id === 'gpu.fresh') + 1);
  assert.equal(result.verified, true);
});

test('Model: a weights hash that is not the published one fails, and so does the verdict', async () => {
  const result = await run(parts({ subject: { manifest_hash: 'd'.repeat(64), model_release_id: MODEL_RELEASE } }));

  assert.equal(line(result, 'weights').status, 'fail');
  assert.match(line(result, 'weights').detail, /dddddddddddd… is not the published manifest/);
  assert.equal(result.verified, false);
});

test('Model: another box type\'s manifest, a model release not on the list, or a box not on the list: fail', async () => {
  for (const p of [
    parts({ boxes: [{ box_id: 'box-1', box_type: 'cpu' }] }),
    parts({ models: [] }),
    parts({ boxes: [] }),
  ]) {
    const result = await run(p);
    assert.equal(line(result, 'weights').status, 'fail');
    assert.equal(result.verified, false);
  }
});

test('Model: no weights hash in the proof is said plainly and is N/A, as the website shows it (not counted)', async () => {
  const result = await run(parts({ subject: {} }));

  assert.equal(line(result, 'weights').status, 'n/a');
  assert.match(line(result, 'weights').detail, /the proof names no weights hash/);
  assert.equal(result.verified, true);
});

test('Model: not checked when Hardware, Fresh and Code did not pass (the keyset is not proven)', async () => {
  const result = await run(parts({ fail: { 'id-2': true } }));

  assert.equal(line(result, 'weights').status, 'fail');
  assert.match(line(result, 'weights').detail, /not checked/);
});

// The gap closed 23 Dec: a listed compose no longer hides the pre-launch status. The box's published proof is judged
// as enforced admission judges it (shared vectors pre_launch_v1.json), as the website's Code row does.
test('pre-launch: a listed compose with a flagged, unknown or missing published status is not VERIFIED', async () => {
  const box = (pre_launch) => [{ box_id: 'box-1', box_type: 'gpu-1', attestation: pre_launch === undefined ? {} : { pre_launch } }];
  const cases = [
    [{ status: 'flagged', sha256: 'f'.repeat(64), length: 9 }, 'pre_launch_not_allowed'],
    [{ status: 'unknown', sha256: null, length: null }, 'pre_launch_unknown'],
    [undefined, 'pre_launch_unknown'],
    [{ status: 'allowed', sha256: 'f'.repeat(64), length: 9 }, 'pre_launch_not_allowed'],
  ];
  for (const [pre, refusal] of cases) {
    const result = await run(parts({ boxes: box(pre) }));

    assert.equal(line(result, 'release').status, 'pass');
    assert.equal(line(result, 'pre-launch').status, 'fail');
    assert.equal(result.pre_launch.refusal, refusal);
    assert.equal(result.verified, false);
  }
  const none = await run(parts());
  assert.equal(line(none, 'pre-launch').status, 'pass');
  assert.equal(none.verified, true);
});
