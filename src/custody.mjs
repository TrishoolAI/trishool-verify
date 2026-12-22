// id-5 key custody (ACI §3.3), for Trishool's two key providers. A dstack box gets its keys from
// the KMS whose root CA public key it measures into RTMR3 (the `key-provider` event; authentic once
// @phala/aci-verifier's id-1 and id-4 pass). That root must be one we trust:
//   - our own dstack KMS: its root from GetMeta on its URLs (every one that answers must agree);
//   - a KMS on Phala Cloud's public list (https://cloud-api.phala.com/api/v1/kms);
//   - or a root you pin with --accept-kms-root (like Phala's pap --accept-dstack-kms-root-public-key).
// Fails closed: a source that cannot be read never makes a pass, and the line says which.

import crypto from 'node:crypto';
import https from 'node:https';

export const LINE_ID = 'id-5';
const TITLE = 'private-key custody: the key provider measured into RTMR3 is our KMS or a Phala KMS';
const TIMEOUT_MS = 15_000;
export const PHALA_KMS_LIST = 'https://cloud-api.phala.com/api/v1/kms';
const MAX_PAGES = 10;

class CustodyFailure extends Error {}
const refuse = (reason) => {
  throw new CustodyFailure(reason);
};
const line = (status, detail) => ({ id: LINE_ID, section: '9.1(5)', title: TITLE, status, detail });

const norm = (hex) => {
  const text = String(hex ?? '').trim().toLowerCase().replace(/^0x/, '');
  if (!/^[0-9a-f]+$/.test(text) || text.length % 2 !== 0) refuse(`not a hex key: ${String(hex).slice(0, 20)}`);
  return text;
};
const short = (hex) => `${hex.slice(0, 12)}…${hex.slice(-8)}`;

/** The KMS root from a GetMeta answer: bootstrap_info.ca_pubkey, else ca_cert's SPKI; both must agree. */
export function kmsRootFromMeta(meta) {
  const fromBootstrap = meta?.bootstrap_info?.ca_pubkey;
  let fromCert;
  if (typeof meta?.ca_cert === 'string' && meta.ca_cert.trim()) {
    fromCert = new crypto.X509Certificate(meta.ca_cert).publicKey.export({ type: 'spki', format: 'der' }).toString('hex');
  }
  const found = new Set([fromBootstrap, fromCert].filter(Boolean).map((v) => String(v).toLowerCase().replace(/^0x/, '')));
  if (found.size === 0) throw new Error('GetMeta names no root (ca_pubkey or ca_cert)');
  if (found.size > 1) throw new Error('GetMeta ca_pubkey and ca_cert disagree');
  return [...found][0];
}

/**
 * GetMeta over HTTPS. A dstack KMS serves TLS from its own CA (RA-TLS), not a public one, so the
 * certificate is not checked against the public CA list: the root read this way is trusted as the
 * operator's address book, the same as Trishool's platform does. Pin it with --accept-kms-root to
 * not depend on that.
 */
export function getMeta(url) {
  return new Promise((resolve, reject) => {
    const request = https.get(`${url.replace(/\/+$/, '')}/prpc/GetMeta?json`, { rejectUnauthorized: false, timeout: TIMEOUT_MS }, (answer) => {
      const chunks = [];
      answer.on('data', (c) => chunks.push(c));
      answer.on('end', () => {
        if (answer.statusCode !== 200) return reject(new Error(`HTTP ${answer.statusCode}`));
        try {
          resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
        } catch {
          reject(new Error('GetMeta is not JSON'));
        }
      });
    });
    request.on('timeout', () => request.destroy(new Error('timed out')));
    request.on('error', reject);
  });
}

async function phalaList(listUrl, fetch) {
  const roots = [];
  for (let page = 1; page <= MAX_PAGES; page += 1) {
    const url = new URL(listUrl);
    url.searchParams.set('page', String(page));
    url.searchParams.set('page_size', '100');
    const answer = await fetch(url.href, { signal: AbortSignal.timeout(TIMEOUT_MS) });
    if (!answer.ok) throw new Error(`HTTP ${answer.status}`);
    const body = await answer.json();
    if (!Array.isArray(body.items)) throw new Error('not a KMS list');
    for (const item of body.items) {
      if (item?.ca_pubkey) roots.push({ root: norm(item.ca_pubkey), name: item.slug || item.label || item.id || '?' });
    }
    if (!(typeof body.pages === 'number' && page < body.pages)) return roots;
  }
  throw new Error('more pages than a KMS list should have');
}

/** The key provider a box measured into RTMR3: { name, id }. */
function measuredKeyProvider(report) {
  const raw = report?.attestation?.evidence?.event_log;
  const events = typeof raw === 'string' ? JSON.parse(raw) : raw ?? [];
  const hits = events.filter((e) => e.imr === 3 && e.event === 'key-provider');
  if (hits.length !== 1) refuse(`the event log has ${hits.length} key-provider events in RTMR3, not one`);
  const payload = JSON.parse(Buffer.from(hits[0].event_payload, 'hex').toString('utf8'));
  return { name: payload.name, id: norm(payload.id) };
}

/**
 * Options: report; ownKmsUrls; noOwnKms (the gateway runs no KMS of its own: an empty ownKmsUrls is
 * then an answer, not a missing source); phalaListUrl (default Phala's); acceptRoots (pinned hex roots);
 * offline (fetch nothing, pinned roots only); getMeta and fetch are injectable for tests.
 */
export async function checkKeyCustody(options) {
  const evidence = {};
  try {
    return { ...line('pass', await run(options, evidence)), evidence };
  } catch (error) {
    if (!(error instanceof CustodyFailure)) throw error;
    return { ...line('fail', error.message), evidence };
  }
}

async function run({ report, ownKmsUrls = [], noOwnKms = false, phalaListUrl = PHALA_KMS_LIST, acceptRoots = [], offline = false, getMeta: meta = getMeta, fetch = globalThis.fetch }, evidence) {
  const provider = measuredKeyProvider(report);
  evidence.key_provider = provider;
  if (provider.name !== 'kms') refuse(`the box's key provider is "${provider.name}", not a dstack KMS`);

  const trusted = acceptRoots.map((r) => ({ root: norm(r), from: 'pinned with --accept-kms-root' }));
  const unread = [];
  if (!offline) {
    // Our own KMS: every URL that answers must give the same root.
    const own = [];
    for (const url of ownKmsUrls) {
      try {
        own.push({ url, root: norm(kmsRootFromMeta(await meta(url))) });
      } catch (error) {
        unread.push(`our KMS ${url} could not be read (${error.message})`);
      }
    }
    const ownRoots = new Set(own.map((o) => o.root));
    if (ownRoots.size > 1) unread.push(`our KMS URLs disagree on the root (${own.map((o) => `${o.url}: ${short(o.root)}`).join(', ')}): not used`);
    else if (ownRoots.size === 1) trusted.push({ root: own[0].root, from: `our dstack KMS (GetMeta ${own.map((o) => o.url).join(', ')})` });
    if (ownKmsUrls.length === 0 && !noOwnKms) unread.push('no URL for our own KMS was given');
    if (noOwnKms) evidence.own_kms = 'none: this gateway runs no KMS of its own (its boxes boot from Phala\'s KMS)';
    try {
      for (const listed of await phalaList(phalaListUrl, fetch)) trusted.push({ root: listed.root, from: `Phala KMS '${listed.name}' (${phalaListUrl})` });
    } catch (error) {
      unread.push(`Phala's list could not be read (${error.message})`);
    }
  }
  evidence.trusted_roots = trusted;
  evidence.unread_sources = unread;
  const match = trusted.find((t) => t.root === provider.id);
  if (match) {
    const also = unread.length ? `; note: ${unread.join('; ')}` : '';
    return `key provider ${short(provider.id)} (measured in RTMR3) = ${match.from}${also}`;
  }
  if (unread.length) refuse(`UNKNOWN: key provider ${short(provider.id)} matches no root we could read, and ${unread.join('; ')}`);
  refuse(`key provider ${short(provider.id)} is not our KMS, a Phala KMS, or a pinned root: unknown KMS${noOwnKms ? ' (this gateway runs no KMS of its own)' : ''}`);
}
