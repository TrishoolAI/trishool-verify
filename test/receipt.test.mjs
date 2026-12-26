// trishool-verify receipt: the spec vectors (copies of the miner repo's tests/vectors) for the
// signature, binding and answer hash, then a synthetic receipt end to end with the network parts
// (Intel PCCS for the quote, the KMS lists for custody) faked. "No" cases first.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { checkReceiptSignature } from '../src/mlkem/receipt.mjs';
import { debugQuote } from './support/debug-quote.mjs';
import { verifyReceipt, formatProblem, reportDataOf, answerHashOf } from '../src/receipt.mjs';

const read = (name) => JSON.parse(readFileSync(new URL(`./fixtures/${name}`, import.meta.url), 'utf8'));
const vectors = read('receipt_v2.json');
const protocol = read('box_protocol_v1.json');
const dev = read('receipt-sample.json');
const sessionKey = (b64url) => [{ key_id: `ed25519:${createHash('sha256').update(Buffer.from(b64url, 'base64url')).digest('hex').slice(0, 32)}`, algo: 'ed25519', public_key: Buffer.from(b64url, 'base64url').toString('hex') }];

test('a v2 receipt with one changed field does not verify', async () => {
  const changed = { ...vectors.receipts[0], resp_sha256: 'ff'.repeat(32) };

  assert.equal(await checkReceiptSignature(changed, sessionKey(vectors.session_key)), false);
});

test('both v2 vectors (plain and sealed) verify under the session key, as the spec signs them', async () => {
  for (const receipt of vectors.receipts) {
    assert.equal(await checkReceiptSignature(receipt, sessionKey(vectors.session_key)), true);
    assert.equal(formatProblem(receipt), undefined);
  }
});

test('format: a completed receipt with no first token is refused; one whose only token was hidden is not', () => {
  const [hidden, noFirst] = vectors.format_cases;

  assert.match(formatProblem(noFirst.receipt), /first_token_at/);
  assert.equal(formatProblem(hidden.receipt), undefined);
});

test('report_data recomputes to the spec vectors, binding 1 and binding 2', () => {
  for (const v of [...protocol.report_data, ...protocol.report_data_binding2]) {
    const got = reportDataOf({ nonce: v.nonce, sessionKey: Buffer.from(v.session_key, 'base64url'), modelReleaseId: v.model_release_id, engine: v.engine ?? null });

    assert.equal(got, v.report_data, v.name);
  }
});

test('resp_sha256 of the vector answer, read as text and as a chat completion', async () => {
  const completion = { choices: [{ message: { content: vectors.answer_text } }] };

  assert.equal((await answerHashOf(Buffer.from(vectors.answer_text))).hash, vectors.answer_resp_sha256);
  assert.equal((await answerHashOf(Buffer.from(JSON.stringify(completion)))).hash, vectors.answer_resp_sha256);
});

// A fake API serving the dev records; `change` edits a copy before it is served.
function api(change = (x) => x) {
  const data = change(structuredClone(dev));
  const routes = {
    [`/v1/receipts/${dev.receipt.receipt_id}`]: { receipt: data.receipt, checks: [] },
    [`/v1/attestations/${dev.attestation.attestation_id}`]: data.attestation,
    [`/v1/attestations/${dev.attestation.attestation_id}/evidence`]: data.evidence,
    '/v1/public/attestations': data.public,
  };
  return async (url) => {
    const body = routes[new URL(url).pathname];
    return { ok: body !== undefined, status: body ? 200 : 404, json: async () => body };
  };
}
const fakes = (over = {}) => ({
  api: 'https://api.test',
  receiptId: dev.receipt.receipt_id,
  verifyQuote: async (report) => (report.attestation.report_data === dev.attestation.attestation_id ? { ok: true, status: 'UpToDate' } : { ok: false, detail: 'quote report_data does not bind the report' }),
  checkKeyCustody: async () => ({ id: 'id-5', title: 'custody', status: 'pass', detail: 'fake' }),
  fetch: api(),
  ...over,
});
const status = (result) => Object.fromEntries(result.lines.map((l) => [l.id, l.status]));

test('a receipt changed after signing: the signature fails and so does the verdict', async () => {
  const result = await verifyReceipt(fakes({ fetch: api((d) => ((d.receipt.usage.completion_tokens += 1), d)) }));

  assert.equal(status(result)['receipt.signature'], 'fail');
  assert.equal(result.verified, false);
});

test('evidence for another session key: the signature and the binding both fail', async () => {
  const other = Buffer.alloc(32, 7).toString('base64url');
  const result = await verifyReceipt(fakes({ fetch: api((d) => ((d.evidence.session_key = other), d)) }));

  assert.equal(status(result)['receipt.signature'], 'fail');
  assert.equal(status(result)['id-2'], 'fail');
  assert.equal(result.verified, false);
});

test('weights not published for the release, or a box release that is not a reference: fail', async () => {
  const weights = await verifyReceipt(fakes({ fetch: api((d) => ((d.public.models[0].box_manifests = []), d)) }));
  const release = await verifyReceipt(fakes({ fetch: api((d) => ((d.public.references = []), d)) }));

  assert.equal(status(weights)['receipt.weights'], 'fail');
  assert.equal(status(release)['receipt.release'], 'fail');
  assert.equal(status(release)['id-4'], 'fail');
  assert.equal(weights.verified || release.verified, false);
});

// A model renamed after the receipt was signed (26 Dec): the release's box manifests are now
// published under the new name, and the hash the box signed under the old name is listed in
// manifest_hashes_before. The receipt is untouched, so its signature still holds.
const NEW_HASH = 'ab'.repeat(32);
const renamed = (before) => (d) => {
  const model = d.public.models[0];
  model.model_id = 'sample-model-renamed';
  const [box] = model.box_manifests;
  if (before !== undefined) box.manifest_hashes_before = before(box.manifest_hash);
  box.manifest_hash = NEW_HASH;
  return d;
};

test('a receipt signed before a rename, with no earlier hashes published: the weights fail (fails closed)', async () => {
  const result = await verifyReceipt(fakes({ fetch: api(renamed()) }));

  assert.equal(status(result)['receipt.weights'], 'fail');
  assert.equal(result.verified, false);
});

test('a hash listed as earlier for another release does not count for this one', async () => {
  const result = await verifyReceipt(fakes({ fetch: api((d) => {
    const signed = renamed()(d).public.models[0];
    d.public.models.push({ ...structuredClone(signed), model_release_id: '00000000-0000-7000-8000-0000000000b2',
      box_manifests: [{ box_type: 'gpu-1', manifest_hash: 'cd'.repeat(32), manifest_hashes_before: [dev.receipt.weights_manifest_hash.slice(7)] }] });
    return d;
  }) }));

  assert.equal(status(result)['receipt.weights'], 'fail');
  assert.equal(result.verified, false);
});

test('a receipt signed before a rename: its hash among the earlier ones published for the release passes, named as such', async () => {
  const result = await verifyReceipt(fakes({ fetch: api(renamed((old) => ['ef'.repeat(32), old])) }));
  const weights = result.lines.find((l) => l.id === 'receipt.weights');

  assert.equal(weights.status, 'pass');
  assert.match(weights.detail, /under an earlier name/);
  assert.match(weights.detail, /signed as sample-model-0\.5b/);
  assert.match(weights.detail, /now sample-model-renamed/);
  assert.equal(result.verified, true);
});

test('a receipt signed under the current name: passes with no earlier-name wording', async () => {
  const result = await verifyReceipt(fakes({ fetch: api((d) => ((d.public.models[0].box_manifests[0].manifest_hashes_before = ['ef'.repeat(32)]), d)) }));
  const weights = result.lines.find((l) => l.id === 'receipt.weights');

  assert.equal(weights.status, 'pass');
  assert.doesNotMatch(weights.detail, /earlier name/);
  assert.equal(result.verified, true);
});

test('an attestation revoked before the answer finished: id-3 fails', async () => {
  const result = await verifyReceipt(fakes({ fetch: api((d) => ((d.attestation.revoked_at = '2026-12-22T01:45:00Z'), d)) }));

  assert.equal(status(result)['id-3'], 'fail');
  assert.equal(result.verified, false);
});

test('a compose hash you pin that is not the measured one: id-4 fails', async () => {
  const result = await verifyReceipt(fakes({ acceptedComposeHashes: ['00'.repeat(32)] }));

  assert.equal(status(result)['id-4'], 'fail');
  assert.equal(result.verified, false);
});

test('a request or answer that is not the one bound: fail', async () => {
  const result = await verifyReceipt(fakes({ request: Buffer.from('{}'), answer: Buffer.from('not it') }));

  assert.equal(status(result)['receipt.request'], 'fail');
  assert.equal(status(result)['receipt.answer'], 'fail');
  assert.equal(result.verified, false);
});

test('the sample receipt: every line passes, with the compose replayed for real from its event log', async () => {
  const result = await verifyReceipt(fakes());

  assert.deepEqual(status(result), {
    'receipt.format': 'pass', 'receipt.signature': 'pass', 'id-1': 'pass', 'id-2': 'pass', 'receipt.key': 'pass', 'id-3': 'pass',
    'id-4': 'pass', 'id-5': 'pass', 'receipt.release': 'pass', 'pre-launch': 'pass', 'receipt.weights': 'pass', 'receipt.request': 'skip', 'receipt.answer': 'skip',
  });
  assert.equal(result.compose_hash, dev.public.references[0].compose_hash);
  assert.equal(result.verified, true);
});

// Intel firmware is information. An OutOfDate quote passes Hardware with
// the status noted, as the platform's receipt check and the proxy do; a quote that does not hold still fails.
test('a receipt from a box on OutOfDate firmware: Hardware passes and notes the TCB status', async () => {
  const verifyQuote = async (report) => (report.attestation.report_data === dev.attestation.attestation_id ? { ok: true, status: 'OutOfDate' } : { ok: false, detail: 'no' });
  const result = await verifyReceipt(fakes({ verifyQuote }));
  const hardware = result.lines.find((l) => l.id === 'id-1');

  assert.equal(hardware.status, 'pass');
  assert.match(hardware.detail, /\(TCB OutOfDate\)/);
  assert.equal(result.verified, true);
});

// A box in TDX debug mode: the quote step fails, as the platform's receipt check does on debug_td.
test('a receipt from a box in TDX debug mode fails Hardware, in plain words, and does not verify', async () => {
  const result = await verifyReceipt(fakes({ fetch: api((d) => ((d.evidence.evidence.cpu.quote = debugQuote(d.evidence.evidence.cpu.quote)), d)) }));
  const hardware = result.lines.find((l) => l.id === 'id-1');

  assert.equal(hardware.status, 'fail');
  assert.equal(hardware.detail, "TDX debug mode is on: the host can read the box's memory");
  assert.equal(status(result)['id-5'], 'fail');
  assert.equal(result.verified, false);
});

test('a receipt whose quote does not hold still fails Hardware', async () => {
  const result = await verifyReceipt(fakes({ verifyQuote: async () => ({ ok: false, detail: 'TCB status is invalid: Revoked' }) }));

  assert.equal(status(result)['id-1'], 'fail');
  assert.equal(result.verified, false);
});

test('a saved receipt file is checked the same as one read by id', async () => {
  const result = await verifyReceipt(fakes({ receiptId: undefined, receipt: structuredClone(dev.receipt) }));

  assert.equal(result.verified, true);
});

test('--request-sha256: a request hash given by the proxy (x-trishool-request-sha256) is checked against req_sha256', async () => {
  const match = await verifyReceipt(fakes({ requestSha256: dev.receipt.req_sha256.toUpperCase() }));
  assert.equal(status(match)['receipt.request'], 'pass');
  assert.equal(match.verified, true);

  const other = await verifyReceipt(fakes({ requestSha256: `sha256:${'0'.repeat(64)}` }));
  assert.equal(status(other)['receipt.request'], 'fail');
  assert.match(other.lines.find((l) => l.id === 'receipt.request').detail, /you gave 000000000000/);
  assert.equal(other.verified, false);
});

test('receipt lines carry plain names, in the Receipts card\'s order (Signed first, Your bytes last)', async () => {
  const result = await verifyReceipt(fakes());

  assert.deepEqual(result.lines.map((l) => l.name), ['Signed', 'Signed', 'Signed', 'Hardware', 'Fresh', 'Fresh', 'Keys', 'Code', 'Code', 'Code', 'Model', 'Your bytes', 'Your bytes']);
  assert.deepEqual(result.lines.map((l) => l.id).slice(0, 3), ['receipt.format', 'receipt.signature', 'receipt.key']);
});

// A box admitted by content: its compose on no list, a published release's with only free fields
// changed (the release published under the same release id, with its rules).
function byContent(d, rules = { free_fields: ['name', 'salt'], extra_envs: [], checked_apart: [] }) {
  const text = JSON.stringify({ ...JSON.parse(d.evidence.evidence.app_compose), name: 'another-name' });
  const hash = createHash('sha256').update(text).digest('hex');
  d.public.references = [{ ...d.public.references[1], name: d.receipt.box.box_release_id, compose_hash: hash, app_compose: text, compose_rules: rules }];
  return d;
}

test('a receipt from a box admitted by content verifies (id-4 and receipt.release), read as an exact one', async () => {
  const result = await verifyReceipt(fakes({ fetch: api((d) => byContent(d)) }));

  assert.equal(status(result)['id-4'], 'pass');
  assert.equal(status(result)['receipt.release'], 'pass');
  assert.doesNotMatch(JSON.stringify(result.lines), /recipe|content match/i);
});

test('a receipt from a box whose compose differs in a field that is not free: id-4 and receipt.release fail', async () => {
  const result = await verifyReceipt(fakes({ fetch: api((d) => byContent(d, { free_fields: ['salt'], extra_envs: [], checked_apart: [] })) }));

  assert.equal(status(result)['id-4'], 'fail');
  assert.equal(status(result)['receipt.release'], 'fail');
  assert.equal(result.verified, false);
});

test('a box admitted by content whose own compose was once listed and then retired still verifies by content', async () => {
  const result = await verifyReceipt(fakes({ fetch: api((d) => {
    const own = { ...d.public.references[0], name: d.receipt.box.box_release_id, state: 'retired', approved: false, retired_at: '2000-01-01T00:00:00Z' };
    byContent(d);
    d.public.references.push(own);
    return d;
  }) }));

  assert.equal(status(result)['receipt.release'], 'pass');
});

// The pre-launch script (shared vectors pre_launch_v1.json): the status the attestation record stored, judged as
// enforced admission judges it. A flagged or unknown record fails the receipt even though its compose is listed.
test('pre-launch: a receipt whose attestation stored flagged, unknown or nothing fails Code (allowed passes above)', async () => {
  const withStatus = (pre) => api((d) => {
    if (pre === undefined) delete d.attestation.pre_launch;
    else d.attestation.pre_launch = { ...d.attestation.pre_launch, ...pre };
    return d;
  });
  const flagged = await verifyReceipt(fakes({ fetch: withStatus({ status: 'flagged' }) }));
  const unknown = await verifyReceipt(fakes({ fetch: withStatus({ status: 'unknown', sha256: null }) }));
  const missing = await verifyReceipt(fakes({ fetch: withStatus(undefined) }));
  const other = await verifyReceipt(fakes({ fetch: withStatus({ sha256: 'f'.repeat(64) }) }));

  for (const result of [flagged, unknown, missing, other]) {
    assert.equal(status(result)['pre-launch'], 'fail');
    assert.equal(status(result)['receipt.release'], 'pass');
    assert.equal(result.verified, false);
  }
  assert.equal(flagged.pre_launch.refusal, 'pre_launch_not_allowed');
  assert.equal(unknown.pre_launch.refusal, 'pre_launch_unknown');
  assert.equal(missing.pre_launch.refusal, 'pre_launch_unknown');
  assert.equal(other.pre_launch.refusal, 'pre_launch_not_allowed');
});

// 25 Dec: the platform saves receipts a few seconds after the answer; until then 404 receipt_pending.
function pendingFor(times, inner = api()) {
  let left = times;
  return async (url) => {
    if (new URL(url).pathname.startsWith('/v1/receipts/') && left > 0) {
      left -= 1;
      return { ok: false, status: 404, json: async () => ({ error: { code: 'receipt_pending', message: 'this receipt is not saved yet; retry shortly' } }) };
    }
    return inner(url);
  };
}

test('a receipt not saved yet (receipt_pending) is waited for, then verified', async () => {
  const slept = [];
  const result = await verifyReceipt(fakes({ fetch: pendingFor(3), sleep: async (ms) => slept.push(ms) }));

  assert.equal(status(result)['receipt.format'], 'pass');
  assert.equal(result.verified, true);
  assert.equal(slept.length, 3);
  assert.ok(result.notes.some((n) => n.includes('not saved yet')));
});

test('a receipt still pending after the wait fails with a clear message', async () => {
  const result = await verifyReceipt(fakes({ fetch: pendingFor(1000), sleep: async () => {}, pendingWaitMs: 0 }));

  assert.equal(status(result)['receipt.format'], 'fail');
  assert.match(result.lines[0].detail, /still not saved .*receipt_pending/);
});

test('an unknown receipt (404 without receipt_pending) fails at once, no waiting', async () => {
  let slept = 0;
  const result = await verifyReceipt(fakes({ receiptId: 'rcpt-unknown', sleep: async () => (slept += 1) }));

  assert.equal(status(result)['receipt.format'], 'fail');
  assert.equal(slept, 0);
});
