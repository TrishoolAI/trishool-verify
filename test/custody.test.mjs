// id-5 key custody: the box's key provider, as measured into RTMR3 (the `key-provider` event),
// must be the root of our own dstack KMS (read from its GetMeta) or of a KMS on Phala's public
// list, or a root pinned with --accept-kms-root. A source that cannot be read never makes a pass.
// "No" cases first.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { checkKeyCustody, kmsRootFromMeta } from '../src/custody.mjs';

const spki = () => crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' }).publicKey.export({ type: 'spki', format: 'der' }).toString('hex');
const OURS = spki();
const PHALA = spki();
const OTHER = spki();
const OWN_URL = 'https://kms.test:8000';
const LIST_URL = 'https://phala.test/api/v1/kms';

function report(id, name = 'kms') {
  const payload = Buffer.from(JSON.stringify({ name, id })).toString('hex');
  const events = [
    { imr: 3, event_type: 134217729, digest: '00', event: 'compose-hash', event_payload: 'ab' },
    { imr: 3, event_type: 134217729, digest: '00', event: 'key-provider', event_payload: payload },
  ];
  return { attestation: { evidence: { event_log: JSON.stringify(events) } } };
}

function sources({ own = OURS, ownStatus = 200, list = [PHALA], listStatus = 200, ownDisagree = false } = {}) {
  const calls = [];
  return {
    calls,
    getMeta: async (url) => {
      calls.push(url);
      if (ownStatus !== 200) throw new Error(`HTTP ${ownStatus}`);
      return { bootstrap_info: { ca_pubkey: ownDisagree && url.includes('2') ? OTHER : own } };
    },
    fetch: async (url) => {
      calls.push(url);
      if (listStatus !== 200) return new Response('', { status: listStatus });
      return Response.json({ total: list.length, page: 1, pages: 1, items: list.map((ca, i) => ({ slug: `kms-${i}`, label: `KMS ${i}`, ca_pubkey: ca })) });
    },
  };
}

const run = (box, s, extra = {}) => checkKeyCustody({ report: box, ownKmsUrls: [OWN_URL], phalaListUrl: LIST_URL, getMeta: s.getMeta, fetch: s.fetch, ...extra });

test('an unknown key provider fails, naming it', async () => {
  const line = await run(report(OTHER), sources());

  assert.equal(line.id, 'id-5');
  assert.equal(line.status, 'fail');
  assert.match(line.detail, /not our KMS|unknown/i);
});

test('a box that measured no key-provider event, or a non-KMS provider, fails', async () => {
  const none = { attestation: { evidence: { event_log: '[]' } } };

  assert.equal((await run(none, sources())).status, 'fail');
  assert.equal((await run(report(OURS, 'local'), sources())).status, 'fail');
});

test('our KMS unreachable and the root on no other list: fails as unconfirmed, never passes', async () => {
  const line = await run(report(OURS), sources({ ownStatus: 503 }));

  assert.equal(line.status, 'fail');
  assert.match(line.detail, /could not|unreachable|UNKNOWN/i);
});

test('Phala\'s list unreachable and the root not ours: fails as unconfirmed', async () => {
  const line = await run(report(PHALA), sources({ listStatus: 500 }));

  assert.equal(line.status, 'fail');
  assert.match(line.detail, /UNKNOWN/);
});

test('our KMS URLs that disagree on the root are refused as a source', async () => {
  const line = await checkKeyCustody({ report: report(OURS), ownKmsUrls: ['https://kms1.test', 'https://kms2.test'], phalaListUrl: LIST_URL, ...sources({ ownDisagree: true }) });

  assert.equal(line.status, 'fail');
  assert.match(line.detail, /disagree/);
});

test('a GetMeta whose ca_cert names another key than ca_pubkey is refused', () => {
  const { privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  assert.throws(() => kmsRootFromMeta({ bootstrap_info: { ca_pubkey: OURS }, ca_cert: selfSigned(privateKey) }), /disagree/);
});

test('our KMS root (from GetMeta) passes', async () => {
  const line = await run(report(OURS), sources());

  assert.equal(line.status, 'pass', line.detail);
  assert.match(line.detail, /our dstack KMS/);
});

test('a Phala KMS root (from Phala\'s public list) passes, naming the KMS', async () => {
  const line = await run(report(PHALA), sources());

  assert.equal(line.status, 'pass', line.detail);
  assert.match(line.detail, /Phala KMS 'kms-0'/);
});

test('our root passes even when Phala\'s list is down (the match does not need it), and says so', async () => {
  const line = await run(report(OURS), sources({ listStatus: 500 }));

  assert.equal(line.status, 'pass');
  assert.match(line.detail, /Phala's list could not be read/);
});

test('offline: only pinned roots, nothing fetched', async () => {
  const s = sources();

  const pinned = await run(report(OTHER.toUpperCase()), s, { acceptRoots: [`0x${OTHER}`], offline: true });
  const unpinned = await run(report(OURS), s, { acceptRoots: [OTHER], offline: true });

  assert.equal(pinned.status, 'pass', pinned.detail);
  assert.match(pinned.detail, /pinned/);
  assert.equal(unpinned.status, 'fail');
  assert.equal(s.calls.length, 0);
});

// A self-signed P-256 certificate for `privateKey`, built by hand (Node has no certificate builder).
function selfSigned(privateKey) {
  const der = (tag, body) => {
    const len = body.length < 128 ? Buffer.from([body.length]) : body.length < 256 ? Buffer.from([0x81, body.length]) : Buffer.from([0x82, body.length >> 8, body.length & 255]);
    return Buffer.concat([Buffer.from([tag]), len, body]);
  };
  const seq = (...parts) => der(0x30, Buffer.concat(parts));
  const oid = (hex) => der(0x06, Buffer.from(hex, 'hex'));
  const ecdsaSha256 = seq(oid('2a8648ce3d040302'));
  const name = seq(der(0x31, seq(oid('550403'), der(0x0c, Buffer.from('t')))));
  const time = der(0x17, Buffer.from('260101000000Z'));
  const pub = crypto.createPublicKey(privateKey).export({ type: 'spki', format: 'der' });
  const tbs = seq(der(0xa0, der(0x02, Buffer.from([2]))), der(0x02, Buffer.from([1])), ecdsaSha256, name, seq(time, der(0x17, Buffer.from('360101000000Z'))), name, pub);
  const sig = crypto.sign('sha256', tbs, privateKey);
  const cert = seq(tbs, ecdsaSha256, der(0x03, Buffer.concat([Buffer.from([0]), sig])));
  return `-----BEGIN CERTIFICATE-----\n${cert.toString('base64').match(/.{1,64}/g).join('\n')}\n-----END CERTIFICATE-----\n`;
}

test('#271: each gateway gets its own KMS list: dev names our dev KMS, production none (Phala only)', async () => {
  const { OWN_KMS } = await import('../src/verify.mjs');
  assert.deepEqual(OWN_KMS['https://api-dev.trishool.ai'], ['https://kms-dev.trishool.ai:8000']);
  assert.deepEqual(OWN_KMS['https://api.trishool.ai'], []);
});

test('#271: on a gateway with no KMS of its own, a Phala root passes with no "no URL" note, and another root is a plain unknown KMS, not UNKNOWN', async () => {
  const phala = await run(report(PHALA), sources(), { ownKmsUrls: [], noOwnKms: true });
  assert.equal(phala.status, 'pass');
  assert.doesNotMatch(phala.detail, /no URL/);

  const other = await run(report(OTHER), sources(), { ownKmsUrls: [], noOwnKms: true });
  assert.equal(other.status, 'fail');
  assert.doesNotMatch(other.detail, /UNKNOWN/);
  assert.match(other.detail, /unknown KMS \(this gateway runs no KMS of its own\)/);

  const unnamed = await run(report(OTHER), sources(), { ownKmsUrls: [] });
  assert.match(unnamed.detail, /UNKNOWN: .*no URL for our own KMS was given/);
});
