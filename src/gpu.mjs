// Fresh GPU evidence (`gpu=fresh`): the box collected NVIDIA evidence for a GPU nonce derived
// from OUR nonce; NVIDIA's attestation service (NRAS v3) checks it and signs the result. This
// passes only if NVIDIA's ES384 tokens verify under NVIDIA's published keys, say the GPUs passed,
// carry our nonce, and name the same GPUs (UEIDs) as the boot record the VM measured into RTMR3.
// The event log behind RTMR3 is replayed by @phala/aci-verifier (id-4), so run this after it.
// Fails closed. The GPU evidence is sent to NVIDIA as is; nothing else leaves this machine.

import crypto from 'node:crypto';
import { attestationStatement } from '@phala/aci-verifier';

export const LINE_ID = 'gpu.fresh';
const TITLE = 'GPUs signed by NVIDIA over our nonce, the same GPUs the VM measured at boot';
const NRAS = 'https://nras.attestation.nvidia.com';
const TIMEOUT_MS = 60_000;
const LEEWAY_S = 60;

class GpuFailure extends Error {}
const refuse = (reason) => {
  throw new GpuFailure(reason);
};
const PPCIE_TITLE = "GPUs signed by NVIDIA over our nonce; a Protected PCIe box: the GPUs Trishool proved at this box's join";
const line = (status, detail, title = TITLE) => ({ id: LINE_ID, title, status, detail });
// dstack measures SHA-256 of the GPU policy into RTMR3 (`gpu-policy-hash`). A Protected PCIe
// (multi-GPU) box boots with exactly {"attest_gpu":false}: dstack's boot GPU check is off, so
// there is no boot record and no gpu-attestation event (box_protocol_v1.md "PPCIe proof"; the
// platform's check_attest_gpu_off_policy).
const ATTEST_GPU_OFF = crypto.createHash('sha256').update('{"attest_gpu":false}').digest('hex');

/** True when RTMR3's event log (replayed by id-4) shows the PPCIe boot: one gpu-policy-hash event,
 *  right after compose-hash (and any init-script-hash), equal to SHA-256 of {"attest_gpu":false},
 *  and no gpu-attestation event. Anything else is the boot-record path. */
export function bootsWithoutGpuRecord(evidence) {
  let events;
  try {
    events = eventsOf(evidence);
  } catch {
    return false;
  }
  if (!Array.isArray(events)) return false;
  const runtime = events.filter((e) => e.imr === 3);
  const names = runtime.map((e) => e.event);
  if (names.includes('gpu-attestation') || names.filter((n) => n === 'gpu-policy-hash').length !== 1) return false;
  const at = names.indexOf('gpu-policy-hash');
  let before = at;
  while (before > 0 && names[before - 1] === 'init-script-hash') before -= 1;
  if (before === 0 || names[before - 1] !== 'compose-hash') return false;
  return String(runtime[at].event_payload ?? '').toLowerCase() === ATTEST_GPU_OFF;
}

const eventsOf = (ev) => (typeof ev.event_log === 'string' ? JSON.parse(ev.event_log) : ev.event_log ?? []);

/** Why this is a CPU box, from measured facts only, or null. The compose is the one id-4 proves;
 *  the event log is the one RTMR3 replays. A CPU box: no gpu-attestation event, no GPU reserved in
 *  the compose, and no boot GPU evidence offered (a box offering any is not taken at its word). */
export function cpuBoxReason(evidence) {
  if (typeof evidence?.app_compose !== 'string') return null;
  let file;
  try {
    file = JSON.parse(evidence.app_compose).docker_compose_file;
  } catch {
    return null;
  }
  if (typeof file !== 'string' || /nvidia|capabilities:\s*\[?\s*["']?gpu/i.test(file) || /["']?gpu["']?\s*$/im.test(file)) return null;
  let events;
  try {
    events = eventsOf(evidence);
  } catch {
    return null;
  }
  if (!Array.isArray(events) || events.length === 0 || events.some((e) => e.event === 'gpu-attestation')) return null;
  if ((evidence.nvidia?.boottime_gpu_evidence ?? []).length > 0 || evidence.nvidia?.attest_gpu) return null;
  return 'CPU box: the measured boot has no GPU record (no gpu-attestation event in RTMR3) and the measured compose reserves no GPU, so there is no GPU to check';
}

/** The GPU nonce for a keyset digest and our nonce: sha256 of the ACI statement. */
export function gpuNonceFor(keysetDigest, nonce) {
  return crypto.createHash('sha256').update(attestationStatement(keysetDigest, nonce)).digest('hex');
}

const decodeJson = (hex) => JSON.parse(Buffer.from(hex, 'hex').toString('utf8'));

async function verifyToken(token, keys, nowS) {
  const [head, body, signature] = String(token).split('.');
  if (!signature) refuse('NVIDIA returned a token that is not a JWT');
  const header = JSON.parse(Buffer.from(head, 'base64url').toString('utf8'));
  if (header.alg !== 'ES384') refuse(`NVIDIA token uses ${header.alg}, not ES384`);
  const jwk = keys.find((k) => k.kid === header.kid);
  if (!jwk) refuse(`NVIDIA token key ${header.kid} is not in NVIDIA's JWKS`);
  const key = await crypto.webcrypto.subtle.importKey('jwk', { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y }, { name: 'ECDSA', namedCurve: 'P-384' }, false, ['verify']);
  const ok = await crypto.webcrypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-384' }, key, Buffer.from(signature, 'base64url'), Buffer.from(`${head}.${body}`));
  if (!ok) refuse('NVIDIA token signature does not verify');
  const claims = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
  if (typeof claims.exp === 'number' && nowS > claims.exp + LEEWAY_S) refuse('NVIDIA token has expired');
  if (typeof claims.nbf === 'number' && nowS + LEEWAY_S < claims.nbf) refuse('NVIDIA token is not valid yet');
  return claims;
}

/** The boot record's UEIDs, after checking it is the record measured into RTMR3. */
function measuredBootUeids(evidence) {
  const bundles = evidence.nvidia?.boottime_gpu_evidence ?? [];
  if (bundles.length !== 1) refuse(`expected one boot GPU record, the report has ${bundles.length}`);
  const record = Buffer.from(bundles[0].evidence, 'hex');
  const events = eventsOf(evidence);
  const measured = events.filter((e) => e.event === 'gpu-attestation');
  if (measured.length !== 1) refuse('the event log has no single gpu-attestation event');
  const event = decodeJson(measured[0].event_payload);
  if (crypto.createHash('sha256').update(record).digest('hex') !== event.evidence_sha256) {
    refuse('the boot GPU record is not the one measured into RTMR3 (gpu-attestation event)');
  }
  const claims = JSON.parse(record.toString('utf8')).claims ?? [];
  if (claims.length !== event.devices) refuse(`the boot record has ${claims.length} GPUs, the measured event says ${event.devices}`);
  return claims.map((c) => String(c.ueid));
}

/** Check the report's fresh GPU evidence. `fetch`, `now` and the NRAS base are injectable. */
export async function checkFreshGpu({ report, nonce, keysetDigest, publishedGpu = null, fetch = globalThis.fetch, now = Date.now, nras = NRAS }) {
  const evidence = { };
  const cpu = cpuBoxReason(report?.attestation?.evidence);
  if (cpu) {
    evidence.cpu_box = true;
    return { ...line('n/a', cpu), evidence };
  }
  const ppcie = bootsWithoutGpuRecord(report?.attestation?.evidence);
  const title = ppcie ? PPCIE_TITLE : TITLE;
  if (ppcie) evidence.gpu_proof = 'ppcie';
  try {
    const detail = await run();
    return { ...line('pass', detail, title), evidence };
  } catch (error) {
    if (!(error instanceof GpuFailure)) throw error;
    return { ...line('fail', error.message, title), evidence };
  }

  async function run() {
    const ev = report?.attestation?.evidence ?? {};
    const nvidia = ev.nvidia;
    if (!nvidia) refuse('the report has no NVIDIA evidence');
    if (nvidia.error) refuse(`the box sent no fresh GPU evidence: ${nvidia.error}${nvidia.error === 'gpu_busy' ? ' (try again in a few minutes)' : ''}`);
    const expected = gpuNonceFor(keysetDigest, nonce);
    evidence.gpu_nonce = expected;
    if (nvidia.nonce !== expected) refuse('the report states another GPU nonce than sha256(statement for our nonce)');
    const body = typeof nvidia.attest_gpu === 'string' ? (nvidia.attest_gpu ? JSON.parse(nvidia.attest_gpu) : {}) : nvidia.attest_gpu;
    const bundles = body?.bundles ?? [];
    if (bundles.length !== 1) refuse(`expected one fresh GPU evidence bundle, got ${bundles.length}`);
    const list = decodeJson(bundles[0].evidence);
    if (!Array.isArray(list) || list.length === 0) refuse('the fresh GPU evidence lists no GPUs');
    if (list.some((g) => String(g.nonce).toLowerCase() !== expected)) refuse('the fresh GPU evidence was collected for another nonce');
    const bootUeids = ppcie ? null : measuredBootUeids(ev);

    const answer = await fetch(`${nras}/v3/attest/gpu`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'User-Agent': 'trishool-verify' },
      body: JSON.stringify({ nonce: expected, arch: list[0].arch, claims_version: '3.0', evidence_list: list.map((g) => ({ certificate: g.certificate, evidence: g.evidence })) }),
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
    if (!answer.ok) refuse(`NVIDIA NRAS answered HTTP ${answer.status}`);
    const [overall, perGpu] = await answer.json();
    const jwks = await fetch(`${nras}/.well-known/jwks.json`, { headers: { 'User-Agent': 'trishool-verify' }, signal: AbortSignal.timeout(TIMEOUT_MS) });
    if (!jwks.ok) refuse(`NVIDIA JWKS answered HTTP ${jwks.status}`);
    const keys = (await jwks.json()).keys ?? [];
    const nowS = Math.floor(now() / 1000);
    const top = await verifyToken(overall?.[1], keys, nowS);
    if (top['x-nvidia-overall-att-result'] !== true) refuse('NVIDIA: overall attestation result is not true');
    if (top.eat_nonce !== expected) refuse('NVIDIA: eat_nonce is not our GPU nonce');
    const gpus = [];
    for (const [name, token] of Object.entries(perGpu ?? {})) {
      const c = await verifyToken(token, keys, nowS);
      if (c.eat_nonce !== expected) refuse(`NVIDIA ${name}: eat_nonce is not our GPU nonce`);
      if (c.measres !== 'success') refuse(`NVIDIA ${name}: measurements ${c.measres}`);
      gpus.push({ name, ueid: String(c.ueid), hwmodel: c.hwmodel, driver: c['x-nvidia-gpu-driver-version'], vbios: c['x-nvidia-gpu-vbios-version'], secboot: c.secboot, dbgstat: c.dbgstat });
    }
    if (gpus.length !== list.length) refuse(`NVIDIA judged ${gpus.length} GPUs, the evidence has ${list.length}`);
    evidence.gpus = gpus;
    if (ppcie) return ppcieVerdict(gpus, expected);
    // Same GPUs: the UEIDs NVIDIA signed for our nonce are exactly the boot record's (RTMR3).
    const fresh = gpus.map((g) => g.ueid).sort();
    const boot = [...bootUeids].sort();
    evidence.fresh_ueids = fresh;
    evidence.boot_ueids = boot;
    evidence.same_gpus_as_boot = JSON.stringify(fresh) === JSON.stringify(boot);
    if (!evidence.same_gpus_as_boot) refuse(`the fresh GPUs (UEIDs ${fresh.join(', ')}) are not the GPUs of the measured boot record (${boot.join(', ')})`);
    const models = [...new Set(gpus.map((g) => g.hwmodel))].join(', ');
    return `${gpus.length} GPU${gpus.length === 1 ? '' : 's'} (${models}, driver ${gpus[0].driver}) passed NRAS v3 for our nonce ${expected.slice(0, 16)}…; tokens verify under NVIDIA's JWKS; same GPU${gpus.length === 1 ? '' : 's'} as the boot record in RTMR3: PASS (UEID ${fresh.map((u) => `${u.slice(0, 8)}…`).join(', ')})`;
  }

  // PPCIe: no boot record exists (measured), so the fresh GPUs are held to what Trishool's platform
  // proved at this box's join and publishes: its NRAS result, GPU count and UEIDs (the platform
  // checks the count against the box type's GPU layout). As on the website's GPU row, this rests
  // on the platform's join proof; NVIDIA's evidence alone does not bind a GPU to this TD.
  function ppcieVerdict(gpus, expected) {
    const fresh = gpus.map((g) => g.ueid).sort();
    evidence.fresh_ueids = fresh;
    if (new Set(fresh).size !== fresh.length) refuse('NVIDIA judged the same GPU (UEID) more than once');
    if (!publishedGpu) refuse("a Protected PCIe box (no boot record, measured): this box is not on Trishool's list, so there is nothing to hold its GPUs to");
    if (publishedGpu.nras_passed !== true) refuse("a Protected PCIe box (no boot record, measured): Trishool's list does not show its join GPU proof passing NVIDIA");
    const published = (publishedGpu.reports ?? []).map((r) => String(r.ueid ?? '')).filter(Boolean).sort();
    evidence.published_ueids = published;
    if (fresh.length !== publishedGpu.count) refuse(`a Protected PCIe box (no boot record, measured): NVIDIA passed ${fresh.length} GPUs, Trishool's list says ${publishedGpu.count}`);
    if (published.length !== fresh.length) refuse(`a Protected PCIe box (no boot record, measured): Trishool's list names ${published.length} GPU UEIDs for this box, not ${fresh.length}`);
    if (JSON.stringify(published) !== JSON.stringify(fresh)) refuse(`a Protected PCIe box (no boot record, measured): the fresh GPUs (UEIDs ${fresh.map((u) => `${u.slice(0, 8)}…`).join(', ')}) are not the GPUs Trishool's list names for this box`);
    const models = [...new Set(gpus.map((g) => g.hwmodel))].join(', ');
    return `${gpus.length} GPUs (${models}, driver ${gpus[0].driver}) passed NRAS v3 for our nonce ${expected.slice(0, 16)}…; tokens verify under NVIDIA's JWKS. Protected PCIe box: booted with {"attest_gpu":false} (measured in RTMR3), so no boot record to compare; they are the ${gpus.length} GPUs Trishool's list names for this box (its join proof, NVIDIA passed): PASS`;
  }
}
