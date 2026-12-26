// trishool-verify receipt: check one answer's receipt yourself, without the platform's own verdict.
// The receipt is a v2 trishool-receipt (miner repo docs/box_protocol_v1.md §"Receipt v2"): Ed25519
// by the box's session key over the canonical JSON of the receipt without `signature`. The chain:
//
//   receipt ──signed by──▶ session key ──bound into──▶ report_data ──inside──▶ TDX quote (Intel root)
//                                                                  └─ RTMR3 ──▶ compose (published)
//
// The platform serves the receipt, the evidence and the published lists; every link above is
// recomputed here from those bytes. What only the platform states (when the attestation was
// admitted or revoked) is shown as such. Fails closed; nothing stores prompt or answer text.

import { createHash } from 'node:crypto';
import { withDebugCheck } from './debug.mjs';
import { verifyQuote as phalaVerifyQuote, verifyComposeMeasurement as phalaCompose } from '@phala/aci-verifier';
import { checkReceiptSignature } from './mlkem/receipt.mjs';
import { answerSha256, sha256Hex, sortedJson } from './mlkem/scheme.mjs';
import { checkKeyCustody as custodyCheck } from './custody.mjs';
import { OWN_KMS } from './verify.mjs';
import { named } from './names.mjs';
import { apartDifferences, checkPreLaunch, matchCompose, matchTargets, sha256Hex as textSha256 } from './compose.mjs';

const TIMEOUT_MS = 120_000;
// The platform saves receipts in batches a few seconds after the answer (seen 2 to 10 s on
// 25 Dec); until then GET /v1/receipts/{id} answers 404 receipt_pending. Wait, never fail on it.
const PENDING_WAIT_MS = 30_000;
const PENDING_POLL_MS = 1_000;
const HEX64 = /^[0-9a-f]{64}$/;
const SHA = /^sha256:[0-9a-f]{64}$/;

// §"Receipt v2": every field a box signs. `cache` (boxes from 7 Dec) and `weights_root` (Hugging
// Face releases) may be absent; anything else missing is a format failure.
const REQUIRED = [
  'v', 'kind', 'receipt_id', 'request_id', 'endpoint', 'method', 'status', 'outcome', 'finish_reason', 'served_at',
  'times', 'model', 'model_release_id', 'weights_manifest_hash', 'usage', 'req_sha256', 'resp_sha256', 'caller',
  'served', 'box', 'session_id', 'workload_keyset_digest', 'key_id', 'e2ee', 'toploc_commitment', 'signature',
];

/** The first format problem of a v2 receipt, or undefined. */
export function formatProblem(r) {
  if (r === null || typeof r !== 'object' || Array.isArray(r)) return 'not a JSON object';
  const missing = REQUIRED.filter((k) => !(k in r));
  if (missing.length) return `missing ${missing.join(', ')}`;
  if (r.v !== 2 || r.kind !== 'trishool-receipt') return `v ${r.v} / kind ${r.kind}: not a v2 trishool-receipt`;
  if (r.method !== 'POST' || r.status !== 200) return 'method must be POST and status 200';
  if (!['completed', 'interrupted'].includes(r.outcome)) return `outcome ${r.outcome}`;
  if (r.outcome === 'completed' && !['stop', 'length', 'tool_calls'].includes(r.finish_reason)) return 'a completed receipt needs a finish_reason';
  for (const k of ['req_sha256', 'resp_sha256']) if (!HEX64.test(r[k] ?? '')) return `${k} is not 64 lowercase hex`;
  if (!SHA.test(r.weights_manifest_hash ?? '')) return 'weights_manifest_hash is not sha256:<hex>';
  if (!/^ed25519:[0-9a-f]{32}$/.test(r.key_id ?? '')) return 'key_id is not ed25519:<32 hex>';
  if (typeof r.signature !== 'string') return 'signature is not a string';
  const b = r.box ?? {};
  if (![b.server_id, b.box_release_id, b.attestation_id].every((x) => typeof x === 'string')) return 'box needs server_id, box_release_id, attestation_id';
  const t = r.times ?? {};
  if (![t.received_at, t.finished_at].every(Number.isInteger)) return 'times needs received_at and finished_at (ms)';
  if (r.outcome === 'completed' && !Number.isInteger(t.first_token_at)) return 'a completed receipt needs times.first_token_at';
  const ordered = t.received_at <= (t.first_token_at ?? t.received_at) && (t.first_token_at ?? t.received_at) <= t.finished_at;
  if (!ordered) return 'times are not received_at ≤ first_token_at ≤ finished_at';
  if (r.served_at !== t.finished_at) return 'served_at is not times.finished_at';
  const u = r.usage ?? {};
  if (!['prompt_tokens', 'cached_tokens', 'completion_tokens'].every((k) => Number.isInteger(u[k]) && u[k] >= 0)) return 'usage counts must be integers ≥ 0';
  return undefined;
}

const field = (x) => {
  const bytes = Buffer.from(x);
  const len = Buffer.alloc(4);
  len.writeUInt32BE(bytes.length);
  return Buffer.concat([len, bytes]);
};

/**
 * §"Evidence binding": report_data from the challenge nonce (UTF-8 text), the 32-byte session key,
 * the release (or "none") and, for binding 2, the engine. Hex.
 */
export function reportDataOf({ nonce, sessionKey, modelReleaseId, engine }) {
  const parts = [field(engine ? 'trishool-report-data-v2' : 'trishool-report-data-v1'), field(nonce), field(sessionKey), field(modelReleaseId ?? 'none')];
  if (engine) parts.push(field(engine.release_id), field(engine.digest));
  return createHash('sha256').update(Buffer.concat(parts)).digest('hex');
}

/** resp_sha256 of an answer file: a chat completion JSON, else the answer text itself (no tool calls). */
export async function answerHashOf(bytes) {
  const text = Buffer.from(bytes).toString('utf8');
  try {
    const parsed = JSON.parse(text);
    if (parsed && Array.isArray(parsed.choices)) return { hash: await answerSha256(parsed), read_as: 'chat completion JSON (choice 0 text + tool calls)' };
  } catch {}
  return { hash: await sha256Hex(new TextEncoder().encode(`${text}\n${sortedJson([])}`)), read_as: 'answer text, exactly as in the file, with no tool calls' };
}

const short = (h) => (typeof h === 'string' ? `${h.replace(/^sha256:/, '').slice(0, 12)}…` : String(h));
const iso = (ms) => new Date(ms).toISOString().replace('.000Z', 'Z');

/**
 * Options: api (base URL); receipt (the object) or receiptId; request, answer (Buffers, optional);
 * requestSha256 (hex: a request hash given by whoever sent it, in place of the body);
 * acceptedComposeHashes, ownKmsUrls, acceptKmsRoots, kmsOffline as the box check takes them.
 * fetch, verifyQuote, verifyComposeMeasurement and checkKeyCustody are injectable for tests.
 */
export async function verifyReceipt(options) {
  const {
    fetch = globalThis.fetch,
    verifyQuote = phalaVerifyQuote,
    verifyComposeMeasurement = phalaCompose,
    checkKeyCustody = custodyCheck,
    log = () => {},
    sleep = (ms) => new Promise((done) => setTimeout(done, ms)),
    pendingWaitMs = PENDING_WAIT_MS,
  } = options;
  const base = options.api.replace(/\/+$/, '');
  const lines = [];
  const notes = [];
  const result = { api: base, lines, notes };
  const add = (id, title, status, detail, by = 'trishool-verify') => lines.push({ id, title, status, detail, by });
  const get = async (path) => {
    const answer = await fetch(`${base}${path}`, { signal: AbortSignal.timeout(TIMEOUT_MS) });
    if (!answer.ok) throw new Error(`GET ${path}: HTTP ${answer.status}`);
    return answer.json();
  };

  // A receipt asked for right after its answer may not be saved yet (receipt_pending): wait.
  const getReceipt = async (id) => {
    const path = `/v1/receipts/${encodeURIComponent(id)}`;
    const until = Date.now() + pendingWaitMs;
    for (let waited = false; ; waited = true) {
      const answer = await fetch(`${base}${path}`, { signal: AbortSignal.timeout(TIMEOUT_MS) });
      if (answer.ok) {
        if (waited) notes.push('the receipt was not saved yet when first asked; it was read once the platform had saved it');
        return answer.json();
      }
      const code = answer.status === 404 ? await answer.json().then((body) => body?.error?.code, () => undefined) : undefined;
      if (code !== 'receipt_pending') throw new Error(`GET ${path}: HTTP ${answer.status}${code ? ` ${code}` : ''}`);
      if (Date.now() >= until) throw new Error(`GET ${path}: still not saved after ${Math.round(pendingWaitMs / 1000)} s (receipt_pending); try again later`);
      log('receipt: not saved yet, waiting');
      await sleep(PENDING_POLL_MS);
    }
  };

  // 0. The receipt: given, or by id.
  let receipt = options.receipt;
  if (receipt === undefined) {
    log(`receipt: ${options.receiptId}`);
    try {
      receipt = (await getReceipt(options.receiptId)).receipt;
    } catch (error) {
      add('receipt.format', 'the receipt is a well-formed v2 trishool-receipt', 'fail', error.message);
      return finish();
    }
    notes.push(`receipt read from ${base}/v1/receipts/${options.receiptId}: only the receipt is used, not the platform's checks next to it`);
  }
  result.receipt_id = receipt?.receipt_id ?? null;
  const bad = formatProblem(receipt);
  add('receipt.format', 'the receipt is a well-formed v2 trishool-receipt (fields, types, times in order)', bad ? 'fail' : 'pass', bad ?? `${receipt.receipt_id} · ${receipt.model} · ${receipt.outcome} · served ${iso(receipt.served_at)}`);
  if (bad) return finish();

  // 1. The box's evidence for the attestation the receipt names.
  const attestationId = receipt.box.attestation_id;
  result.attestation_id = attestationId;
  let record;
  let stored;
  try {
    log(`attestation: ${attestationId.slice(0, 16)}…`);
    record = await get(`/v1/attestations/${attestationId}`);
    stored = await get(`/v1/attestations/${attestationId}/evidence`);
  } catch (error) {
    add('receipt.signature', 'signed by the box session key', 'fail', `the box's evidence could not be read: ${error.message}`);
    return finish();
  }
  const evidence = stored.evidence ?? {};
  let sessionKey;
  try {
    sessionKey = Buffer.from(stored.session_key ?? '', 'base64url');
    if (sessionKey.length !== 32) throw new Error();
  } catch {
    sessionKey = undefined;
  }

  // 2. Signature, exactly as §"Receipt v2": Ed25519 by the session key over JCS without `signature`.
  const signingKey = sessionKey && { key_id: receipt.key_id, algo: 'ed25519', public_key: sessionKey.toString('hex') };
  const signed = signingKey ? await checkReceiptSignature(receipt, [signingKey]) : false;
  add('receipt.signature', `Ed25519 signature by the box's session key (key_id ${receipt.key_id})`, signed ? 'pass' : 'fail',
    signed ? 'verifies over the canonical JSON of the receipt without signature; key_id = first 32 hex of SHA-256(session key)'
      : !sessionKey ? 'the evidence carries no 32-byte session key' : 'does not verify under the session key of the attestation it names (or key_id does not name that key)');

  // 3. id-2 first (it fixes the report_data the quote must hold): recompute the binding.
  const engine = evidence.engine ?? null;
  const recomputed = sessionKey && typeof stored.nonce === 'string'
    ? reportDataOf({ nonce: stored.nonce, sessionKey, modelReleaseId: evidence.model_release_id ?? null, engine })
    : undefined;
  result.report_data = recomputed ?? null;
  const bindingOk = recomputed !== undefined && recomputed === attestationId && recomputed === evidence.report_data;
  const bindingTitle = 'report_data recomputed from the challenge nonce, session key, release' + (engine ? ' and engine (binding 2)' : ' (binding 1)');

  // id-1: the quote verifies to Intel's root and holds that report_data.
  // tee_type 'tdx': a dstack box's quote is a TDX quote; verifyQuote still refuses one that verifies as another type.
  const report = {
    attestation: {
      tee_type: 'tdx',
      report_data: recomputed ?? '',
      evidence: { quote: evidence.cpu?.quote, event_log: JSON.stringify(evidence.cpu?.event_log ?? []), app_compose: evidence.app_compose },
    },
  };
  if (typeof evidence.cpu?.quote !== 'string') {
    add('id-1', 'hardware quote verifies to the TEE vendor root and binds report_data', 'fail',
      evidence.format === 'trishool-operator-attested-v1' ? 'an operator-attested box: no TDX quote, so nothing hardware-backed to check' : 'the evidence carries no TDX quote', '@phala/aci-verifier');
  } else if (recomputed === undefined) {
    add('id-1', 'hardware quote verifies to the TEE vendor root and binds report_data', 'fail', 'not checked: no report_data could be recomputed (see id-2)', '@phala/aci-verifier');
  } else {
    log('quote: @phala/aci-verifier verifyQuote (Intel root, Phala PCCS)');
    let quote;
    try {
      quote = await verifyQuote(report);
    } catch (error) {
      quote = { ok: false, detail: error.message };
    }
    // A debug TD fails here, as the platform's receipt check fails its quote step on debug_td.
    const hardware = withDebugCheck({ status: quote.ok ? 'pass' : 'fail',
      detail: quote.ok ? `TDX quote verified to the Intel root (TCB ${quote.status}); its report_data is the one recomputed in id-2` : quote.detail ?? 'quote verification failed' }, evidence.cpu.quote);
    add('id-1', 'hardware quote verifies to the TEE vendor root and binds report_data', hardware.status, hardware.detail, '@phala/aci-verifier');
  }
  add('id-2', bindingTitle, bindingOk ? 'pass' : 'fail',
    bindingOk ? `${short(recomputed)} = the attestation id the receipt names = the evidence's report_data; nonce ${String(stored.nonce).slice(0, 12)}… was the platform's challenge`
      : recomputed === undefined ? 'the evidence lacks a nonce or a session key' : `recomputed ${short(recomputed)}, receipt names ${short(attestationId)}, evidence says ${short(evidence.report_data)}`);

  // receipt.key: the signer is the key bound into the quote, and the receipt's box fields agree.
  const keyId = sessionKey ? `ed25519:${createHash('sha256').update(sessionKey).digest('hex').slice(0, 32)}` : undefined;
  const keyFacts = [
    ['key_id', receipt.key_id, keyId],
    ['session_id', receipt.session_id, `sha256:${attestationId}`],
    ['model_release_id', receipt.model_release_id, evidence.model_release_id],
  ];
  const keyWrong = keyFacts.find(([, got, want]) => got !== want);
  const recordKey = record.keys?.receipt_signing_key_id ?? record.session_key_id;
  add('receipt.key', "the receipt's key is the attested session key, for the release the quote binds", !keyWrong && bindingOk ? 'pass' : 'fail',
    keyWrong ? `receipt ${keyWrong[0]} ${String(keyWrong[1]).slice(0, 40)} ≠ ${String(keyWrong[2]).slice(0, 40)}`
      : !bindingOk ? 'not shown: the binding (id-2) did not hold'
        : `${receipt.key_id} is the key in report_data; release ${receipt.model_release_id}${recordKey && recordKey !== receipt.key_id ? `; note: the platform record names ${recordKey}` : ''}`);

  // id-3: the attestation was in force when the answer was served (the platform's record of when).
  const admitted = Date.parse(record.checked_at ?? stored.checked_at ?? '');
  const revoked = record.revoked_at ? Date.parse(record.revoked_at) : null;
  const verdict = record.verdict ?? stored.verdict;
  const inForce = verdict === 'pass' && admitted <= receipt.times.received_at && (revoked === null || revoked > receipt.times.finished_at);
  add('id-3', 'the attestation was in force when the answer was served (platform record: admitted, not revoked)', inForce ? 'pass' : 'fail',
    `verdict ${verdict}; admitted ${Number.isNaN(admitted) ? '?' : iso(admitted)}; received ${iso(receipt.times.received_at)}; ${revoked === null ? 'not revoked' : `revoked ${iso(revoked)}`}`);

  // Published lists: the approved composes (id-4), box releases and weights manifests.
  let pub = { references: [], models: [] };
  try {
    pub = await get('/v1/public/attestations');
  } catch (error) {
    notes.push(`the public list could not be read: ${error.message}`);
  }
  const refs = pub.references ?? [];
  let accepted = options.acceptedComposeHashes ?? [];
  if (accepted.length === 0) {
    accepted = refs.filter((r) => r.approved && typeof r.compose_hash === 'string').map((r) => r.compose_hash.toLowerCase());
    notes.push(`compose checked against the ${accepted.length} approved hash(es) on Trishool's list (${base}/v1/public/attestations); --accept-compose narrows it`);
  }
  // A compose on no list is accepted when its measured text matches a published release's as
  // admission matches it (compose.mjs); one that differs in a field left to another check is not.
  const content = contentOf(evidence.app_compose, refs, accepted, options.acceptedComposeHashes ?? []);
  if (content) accepted = [...accepted, content.hash];

  // id-4: the event log replays to the quote's RTMR3 and names an accepted compose.
  let composeHash;
  try {
    const measured = await verifyComposeMeasurement(report);
    composeHash = measured.composeHash;
    const failed = measured.checks?.find((c) => !c.ok);
    if (!measured.ok) add('id-4', 'the running compose is measured into the quote', 'fail', failed?.detail ?? 'compose measurement failed', '@phala/aci-verifier');
    else if (!accepted.includes(composeHash)) add('id-4', 'the running compose is measured into the quote', 'fail', `measured compose-hash=${composeHash} is not an accepted (approved) compose`, '@phala/aci-verifier');
    else add('id-4', 'the running compose is measured into the quote', 'pass', `compose-hash=${short(composeHash)} replays from the event log to the quote's RTMR3 and is approved`, '@phala/aci-verifier');
  } catch (error) {
    add('id-4', 'the running compose is measured into the quote', 'fail', `the evidence could not be measured: ${error.message}`, '@phala/aci-verifier');
  }
  result.compose_hash = composeHash ?? null;

  // id-5: the key provider measured into RTMR3 is a KMS we trust (only on a proven quote).
  const proven = ['id-1', 'id-2', 'id-4'].every((id) => lines.some((l) => l.id === id && l.status === 'pass'));
  if (!proven) {
    add('id-5', 'private-key custody: the key provider measured into RTMR3 is our KMS or a Phala KMS', 'fail', 'not checked: Hardware, Fresh and Code (id-1, id-2, id-4) did not all pass');
  } else {
    log('custody: key providers');
    const custody = await checkKeyCustody({
      report, fetch, ownKmsUrls: options.ownKmsUrls?.length ? options.ownKmsUrls : OWN_KMS[base] ?? [],
      noOwnKms: !options.ownKmsUrls?.length && Array.isArray(OWN_KMS[base]) && OWN_KMS[base].length === 0,
      acceptRoots: options.acceptKmsRoots ?? [], offline: options.kmsOffline ?? false,
    });
    add('id-5', custody.title, custody.status, custody.detail);
    result.custody_evidence = custody.evidence;
  }

  // receipt.release: the box release is a published reference with the measured compose.
  const releaseInForce = (r) => r && r.approved && (!r.approved_at || Date.parse(r.approved_at) <= receipt.times.received_at)
    && (!r.retired_at || Date.parse(r.retired_at) >= receipt.times.finished_at);
  const exact = refs.find((r) => r.name === receipt.box.box_release_id && r.compose_hash === composeHash);
  const byContent = content && content.hash === composeHash && content.target.name === receipt.box.box_release_id ? content.target : undefined;
  // The box's own compose may have been listed once and retired; content still decides (as admission).
  const release = releaseInForce(exact) || !byContent ? exact ?? byContent : byContent;
  const releaseOk = releaseInForce(release);
  add('receipt.release', `box release ${receipt.box.box_release_id} is a published reference with the measured compose`, releaseOk ? 'pass' : 'fail',
    !composeHash ? 'not checked: no measured compose (see id-4)'
      : !release ? `no reference on the public list is named ${receipt.box.box_release_id} with compose ${short(composeHash)}`
        : `${release.state}; approved ${release.approved_at ?? '?'}${release.retired_at ? `; retired ${release.retired_at}` : ''}${releaseOk ? '' : ': not approved when this answer was served'}`);

  // pre-launch: the box's script, the status its attestation record stored judged as enforced admission judges it.
  const preLaunch = checkPreLaunch({ publicList: pub, serverId: receipt.box.server_id, appCompose: evidence.app_compose, record });
  add(preLaunch.id, preLaunch.title, preLaunch.status, preLaunch.detail);
  result.pre_launch = { status: preLaunch.status, ...preLaunch.evidence };

  // receipt.weights: the weights the receipt names are a published manifest of that model release,
  // under its current name or one it was served under before a rename (a receipt keeps the name it
  // was signed with; the manifest's engine_settings.served_model_name is part of the hash).
  const wanted = receipt.weights_manifest_hash.slice('sha256:'.length);
  const model = (pub.models ?? []).find((m) => m.model_release_id === receipt.model_release_id);
  const { current, before } = publishedManifests(model);
  const published = [...current, ...before];
  const earlier = !current.includes(wanted) && before.includes(wanted);
  const boxSaid = evidence.weight_hashes?.manifest_hash;
  const weightsOk = published.includes(wanted) && (boxSaid === undefined || boxSaid === wanted);
  add('receipt.weights', 'weights_manifest_hash is a published manifest of the model release', weightsOk ? 'pass' : 'fail',
    !model ? `model release ${receipt.model_release_id} is not on the public list`
      : !published.includes(wanted) ? `${short(wanted)} is not among ${model.model_id}'s ${current.length} published manifest(s)${before.length ? ` or its ${before.length} under earlier names` : ''}`
        : boxSaid !== undefined && boxSaid !== wanted ? `the box's evidence reported manifest ${short(boxSaid)}, the receipt ${short(wanted)}`
          : earlier ? `${short(wanted)} is published for this release under an earlier name (the receipt is signed as ${receipt.model}; the release is now ${model.model_id}, ${model.state}); the box reported the same at attestation`
            : `${short(wanted)} is published for ${model.model_id} (${model.state}); the box reported the same at attestation`);

  // receipt.request / receipt.answer: only with the bytes the caller kept.
  if (options.requestSha256 !== undefined) {
    const want = String(options.requestSha256).toLowerCase().replace(/^(0x|sha256:)/, '');
    add('receipt.request', 'req_sha256 is the request hash you were given (e.g. a proxy\'s x-trishool-request-sha256)', want === receipt.req_sha256 ? 'pass' : 'fail',
      want === receipt.req_sha256 ? `${short(want)} matches` : `you gave ${short(want)}, the receipt binds ${short(receipt.req_sha256)}`);
  } else if (options.request !== undefined) {
    const got = await sha256Hex(new Uint8Array(options.request));
    add('receipt.request', `req_sha256 is the SHA-256 of your request body${receipt.e2ee ? ' (the plaintext JSON you sealed)' : ''}`, got === receipt.req_sha256 ? 'pass' : 'fail',
      got === receipt.req_sha256 ? `${short(got)} matches` : `your file hashes to ${short(got)}, the receipt binds ${short(receipt.req_sha256)}`);
  } else {
    add('receipt.request', 'req_sha256 is your request body', 'skip', 'not run: pass --request <file> with the exact body you sent, or --request-sha256 <hex>');
  }
  if (options.answer !== undefined) {
    const { hash, read_as: readAs } = await answerHashOf(options.answer);
    add('receipt.answer', 'resp_sha256 is your answer (text, a newline, then its tool calls)', hash === receipt.resp_sha256 ? 'pass' : 'fail',
      `${hash === receipt.resp_sha256 ? `${short(hash)} matches` : `your answer hashes to ${short(hash)}, the receipt binds ${short(receipt.resp_sha256)}`}; read as ${readAs}`);
  } else {
    add('receipt.answer', 'resp_sha256 is your answer', 'skip', 'not run: pass --answer <file> (the chat completion JSON, or the answer text)');
  }
  return finish();

  function finish() {
    lines.splice(0, lines.length, ...named(lines)); // plain names, in the Receipts card's order
    const counted = lines.filter((l) => l.status !== 'skip' && l.status !== 'n/a');
    result.verified = counted.length > 0 && counted.every((l) => l.status === 'pass') && ['receipt.signature', 'id-1', 'id-2', 'id-4'].every((id) => lines.some((l) => l.id === id));
    return result;
  }
}

/** A model release's published box manifest hashes: `current` (under the name it is served under
 * now) and `before` (the same manifests under each name it was served under before a rename, from
 * box_manifests[].manifest_hashes_before; empty when the list has none). Bare lowercase hex. */
export function publishedManifests(model) {
  const hex = (h) => (typeof h === 'string' ? h.toLowerCase().replace(/^sha256:/, '') : undefined);
  const boxes = Array.isArray(model?.box_manifests) ? model.box_manifests : [];
  const current = boxes.map((b) => hex(b.manifest_hash)).filter(Boolean);
  const before = boxes.flatMap((b) => (Array.isArray(b.manifest_hashes_before) ? b.manifest_hashes_before : [])).map(hex).filter(Boolean);
  return { current, before };
}

/** The published release a receipt's measured app-compose matches by content: {hash, target}, or
 * null (no text, already accepted, not in your --accept-compose, no match, or a field the release
 * leaves to another check differs: a receipt carries no proof of that check, so it fails closed). */
function contentOf(text, refs, accepted, given) {
  if (typeof text !== 'string') return null;
  const hash = textSha256(text);
  if (accepted.includes(hash) || (given.length && !given.includes(hash))) return null;
  const { target } = matchCompose(text, hash, matchTargets(refs));
  return target && apartDifferences(text, target).length === 0 ? { hash, target } : null;
}
