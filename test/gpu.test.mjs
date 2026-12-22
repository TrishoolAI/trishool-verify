// Fresh GPU evidence (gpu=fresh): NVIDIA's signed answer must be over our nonce, pass, and name
// the GPUs the VM's measured boot record names. "No" cases first.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { readFileSync } from 'node:fs';
import { checkFreshGpu, gpuNonceFor } from '../src/gpu.mjs';
import { fakeNras, nvidiaBlock } from './support/fake-nras.mjs';

const KEYSET = `sha256:${'d'.repeat(64)}`;
const NONCE = 'a'.repeat(64);
const GPU_NONCE = gpuNonceFor(KEYSET, NONCE);

function report(block) {
  return { attestation: { evidence: { nvidia: block.nvidia, event_log: block.event_log } } };
}
const check = (nras, block) => checkFreshGpu({ report: report(block), nonce: NONCE, keysetDigest: KEYSET, fetch: nras.fetch, now: nras.now });

test('the GPU nonce is sha256 of the ACI statement', () => {
  const statement = `{"keyset_digest":"${KEYSET}","nonce":"${NONCE}","purpose":"aci.report_data.v1"}`;
  assert.equal(GPU_NONCE, crypto.createHash('sha256').update(statement).digest('hex'));
});

test('fails when the box could not collect (gpu_busy), without calling NVIDIA', async () => {
  const nras = fakeNras();

  const line = await check(nras, nvidiaBlock(GPU_NONCE, { error: 'gpu_busy' }));

  assert.equal(line.status, 'fail');
  assert.match(line.detail, /gpu_busy/);
  assert.equal(nras.calls.length, 0);
});

test('fails when the report states another GPU nonce than ours', async () => {
  const line = await check(fakeNras(), nvidiaBlock('b'.repeat(64)));

  assert.equal(line.status, 'fail');
  assert.match(line.detail, /nonce/);
});

test('fails when the evidence was collected for another nonce', async () => {
  const line = await check(fakeNras(), nvidiaBlock(GPU_NONCE, { evidenceNonce: 'c'.repeat(64) }));

  assert.equal(line.status, 'fail');
});

test('fails when NVIDIA\'s token is not signed by a key in NVIDIA\'s JWKS', async () => {
  const line = await check(fakeNras({ signer: 'other' }), nvidiaBlock(GPU_NONCE));

  assert.equal(line.status, 'fail');
  assert.match(line.detail, /signature/);
});

test('fails when NVIDIA says the GPUs did not pass', async () => {
  const line = await check(fakeNras({ result: false }), nvidiaBlock(GPU_NONCE));

  assert.equal(line.status, 'fail');
});

test('fails when NVIDIA\'s eat_nonce is not ours', async () => {
  const line = await check(fakeNras({ eatNonce: 'e'.repeat(64) }), nvidiaBlock(GPU_NONCE));

  assert.equal(line.status, 'fail');
  assert.match(line.detail, /eat_nonce/);
});

test('fails on an expired token', async () => {
  const line = await check(fakeNras({ expired: true }), nvidiaBlock(GPU_NONCE));

  assert.equal(line.status, 'fail');
});

test('fails when the fresh GPUs are not the ones the measured boot record names', async () => {
  const line = await check(fakeNras({ ueid: '999' }), nvidiaBlock(GPU_NONCE));

  assert.equal(line.status, 'fail');
  assert.match(line.detail, /boot record/);
});

test('fails when the boot record is not the one measured into RTMR3', async () => {
  const line = await check(fakeNras(), nvidiaBlock(GPU_NONCE, { measuredSha: '0'.repeat(64) }));

  assert.equal(line.status, 'fail');
  assert.match(line.detail, /RTMR3|measured/);
});

test('passes: NVIDIA-signed, over our nonce, the same GPUs as the measured boot record', async () => {
  const line = await check(fakeNras(), nvidiaBlock(GPU_NONCE));

  assert.equal(line.status, 'pass', line.detail);
  assert.match(line.detail, /1 GPU/);
});

// Saved evidence from a live dev H100 (gpu=fresh, 20 Dec 2026): the real fresh evidence, boot
// record and RTMR3 event. NVIDIA is faked (its tokens carry the UEID it is told), so these test
// the same-GPU comparison on real data.
const saved = JSON.parse(readFileSync(new URL('./fixtures/dev-h100-gpu-fresh-20dec.json', import.meta.url), 'utf8'));
const savedBootUeid = String(JSON.parse(Buffer.from(saved.attestation.evidence.nvidia.boottime_gpu_evidence[0].evidence, 'hex')).claims[0].ueid);
const checkSaved = (nras, report = saved) => checkFreshGpu({ report, nonce: saved.nonce, keysetDigest: saved.workload_keyset_digest, fetch: nras.fetch, now: nras.now });

test('saved H100 evidence: a fresh GPU that is not the boot record\'s GPU fails, both UEIDs shown', async () => {
  const result = await checkSaved(fakeNras({ ueid: '1234567890' }));

  assert.equal(result.status, 'fail');
  assert.equal(result.evidence.same_gpus_as_boot, false);
  assert.deepEqual(result.evidence.boot_ueids, [savedBootUeid]);
  assert.deepEqual(result.evidence.fresh_ueids, ['1234567890']);
});

test('saved H100 evidence: a boot record edited to name another GPU no longer matches RTMR3', async () => {
  const edited = structuredClone(saved);
  const record = JSON.parse(Buffer.from(edited.attestation.evidence.nvidia.boottime_gpu_evidence[0].evidence, 'hex'));
  record.claims[0].ueid = '1234567890';
  edited.attestation.evidence.nvidia.boottime_gpu_evidence[0].evidence = Buffer.from(JSON.stringify(record)).toString('hex');

  const result = await checkSaved(fakeNras({ ueid: '1234567890' }), edited);

  assert.equal(result.status, 'fail');
  assert.match(result.detail, /RTMR3/);
});

test('saved H100 evidence: the fresh evidence is for our nonce and the same GPU as the boot record: PASS', async () => {
  const result = await checkSaved(fakeNras({ ueid: savedBootUeid }));

  assert.equal(result.status, 'pass', result.detail);
  assert.equal(result.evidence.same_gpus_as_boot, true);
  assert.match(result.detail, /same GPU as the boot record in RTMR3: PASS/);
});

// A CPU box (RC gate, 20 Dec 2026): the measured boot has no GPU record and the measured compose
// reserves no GPU, so there is no GPU to check: gpu.fresh is not applicable, not failed. Only
// measured facts decide it (the compose is id-4's, the event log is RTMR3's replay): anything
// GPU-shaped keeps the check and its failures.
const CPU_COMPOSE = JSON.stringify({ docker_compose_file: 'services:\n  engine:\n    image: "r.test/trishool-engine@sha256:' + 'e'.repeat(64) + '"\n' });
const GPU_COMPOSE = JSON.stringify({ docker_compose_file: 'services:\n  engine:\n    image: "r.test/trishool-engine@sha256:' + 'e'.repeat(64) + '"\n    deploy:\n      resources:\n        reservations:\n          "devices":\n            - "driver": "nvidia"\n              "count": "all"\n              "capabilities":\n                - "gpu"\n' });
const KEY_PROVIDER = { imr: 3, event_type: 134217729, digest: '00', event: 'key-provider', event_payload: '7b7d' };
const cpuReport = ({ compose = CPU_COMPOSE, nvidia, events = [KEY_PROVIDER] } = {}) => ({
  attestation: { evidence: { app_compose: compose, event_log: JSON.stringify(events), ...(nvidia ? { nvidia } : {}) } },
});
const checkReport = (nras, r) => checkFreshGpu({ report: r, nonce: NONCE, keysetDigest: KEYSET, fetch: nras.fetch, now: nras.now });

test('a GPU compose with no measured GPU boot record still fails (not n/a)', async () => {
  const nras = fakeNras();

  const line = await checkReport(nras, cpuReport({ compose: GPU_COMPOSE }));

  assert.equal(line.status, 'fail');
  assert.equal(nras.calls.length, 0);
});

test('a measured GPU boot record without fresh evidence still fails (not n/a)', async () => {
  const block = nvidiaBlock(GPU_NONCE, { error: 'gpu_unavailable' });

  const line = await checkReport(fakeNras(), cpuReport({ nvidia: block.nvidia, events: JSON.parse(block.event_log) }));

  assert.equal(line.status, 'fail');
  assert.match(line.detail, /gpu_unavailable/);
});

test('a report with no compose to read is not called a CPU box', async () => {
  const line = await checkReport(fakeNras(), { attestation: { evidence: { event_log: '[]' } } });

  assert.equal(line.status, 'fail');
});

test('a box claiming GPU boot evidence that RTMR3 does not measure is not called a CPU box', async () => {
  const block = nvidiaBlock(GPU_NONCE);

  const line = await checkReport(fakeNras(), cpuReport({ nvidia: block.nvidia }));

  assert.equal(line.status, 'fail');
});

test('CPU box: no measured GPU, no GPU in the compose, no evidence: n/a, NVIDIA not called', async () => {
  const nras = fakeNras();

  const line = await checkReport(nras, cpuReport());

  assert.equal(line.status, 'n/a', line.detail);
  assert.match(line.detail, /CPU box/);
  assert.equal(nras.calls.length, 0);
});

test('CPU box that answers gpu_unavailable (it has no GPU to collect from): n/a', async () => {
  const line = await checkReport(fakeNras(), cpuReport({ nvidia: { nonce: GPU_NONCE, attest_gpu: '', error: 'gpu_unavailable' } }));

  assert.equal(line.status, 'n/a', line.detail);
});

// A multi-GPU box on Protected PCIe (box_protocol_v1.md "PPCIe proof"; platform multi_gpu.py):
// it boots with dstack's GPU policy exactly {"attest_gpu":false}, so RTMR3 has no gpu-attestation
// event and there is no boot record to compare with. The platform proves its GPUs at join instead
// and publishes them (count, NRAS result, UEIDs). Here: NVIDIA passes every fresh GPU for our
// nonce, and they are the GPUs Trishool's list names for this box. The fixture is CONSTRUCTED
// (see its "about"): no multi-GPU box report exists in our records.
const ppcie = JSON.parse(readFileSync(new URL('./fixtures/ppcie-8gpu-constructed.json', import.meta.url), 'utf8'));
const PPCIE_UEIDS = ppcie.published_gpu.reports.map((r) => r.ueid);
const POLICY_DEFAULT = crypto.createHash('sha256').update('{}').digest('hex');

function ppcieReport({ events = ppcie.event_log, nonce = GPU_NONCE } = {}) {
  const list = JSON.parse(Buffer.from(ppcie.attest_gpu.bundles[0].evidence, 'hex')).map((g) => ({ ...g, nonce }));
  const bundles = [{ ...ppcie.attest_gpu.bundles[0], evidence: Buffer.from(JSON.stringify(list)).toString('hex') }];
  return { attestation: { evidence: { app_compose: GPU_COMPOSE, event_log: JSON.stringify(events), nvidia: { nonce: GPU_NONCE, attest_gpu: { bundles } } } } };
}
const checkPpcie = (nras, { report = ppcieReport(), publishedGpu = ppcie.published_gpu } = {}) =>
  checkFreshGpu({ report, nonce: NONCE, keysetDigest: KEYSET, fetch: nras.fetch, now: nras.now, publishedGpu });

test('PPCIe 8-GPU box: every GPU passed NVIDIA for our nonce and they are the GPUs Trishool proved at join: PASS', async () => {
  const result = await checkPpcie(fakeNras({ ueids: PPCIE_UEIDS }));

  assert.equal(result.status, 'pass', result.detail);
  assert.match(result.detail, /8 GPUs/);
  assert.match(result.detail, /Protected PCIe/);
  assert.match(result.detail, /no boot record/);
  assert.equal(result.evidence.gpu_proof, 'ppcie');
});

test('PPCIe: a fresh GPU that is not one Trishool\'s list names for this box fails', async () => {
  const result = await checkPpcie(fakeNras({ ueids: [...PPCIE_UEIDS.slice(0, 7), '999'] }));

  assert.equal(result.status, 'fail');
  assert.match(result.detail, /not the GPUs Trishool's list/);
});

test('PPCIe: fewer GPUs than the box\'s published count fails', async () => {
  const report = ppcieReport();
  const list = JSON.parse(Buffer.from(report.attestation.evidence.nvidia.attest_gpu.bundles[0].evidence, 'hex')).slice(0, 4);
  report.attestation.evidence.nvidia.attest_gpu.bundles[0].evidence = Buffer.from(JSON.stringify(list)).toString('hex');

  const result = await checkPpcie(fakeNras({ ueids: PPCIE_UEIDS.slice(0, 4) }), { report });

  assert.equal(result.status, 'fail');
  assert.match(result.detail, /4 GPUs, Trishool's list says 8/);
});

test('PPCIe: the same GPU twice is refused', async () => {
  const result = await checkPpcie(fakeNras({ ueids: [...PPCIE_UEIDS.slice(0, 7), PPCIE_UEIDS[0]] }));

  assert.equal(result.status, 'fail');
});

test('PPCIe: a box not on Trishool\'s list, or one whose join proof did not pass NVIDIA, fails', async () => {
  for (const publishedGpu of [null, { ...ppcie.published_gpu, nras_passed: false }, { ...ppcie.published_gpu, reports: [] }]) {
    const result = await checkPpcie(fakeNras({ ueids: PPCIE_UEIDS }), { publishedGpu });
    assert.equal(result.status, 'fail', JSON.stringify(publishedGpu));
  }
});

test('the PPCIe path needs the measured policy to be exactly {"attest_gpu":false}, right after compose-hash', async () => {
  const swap = (payload) => ppcie.event_log.map((e) => (e.event === 'gpu-policy-hash' ? { ...e, event_payload: payload } : e));
  const moved = (() => {
    const events = ppcie.event_log.filter((e) => e.event !== 'gpu-policy-hash');
    const policy = ppcie.event_log.find((e) => e.event === 'gpu-policy-hash');
    return [...events.slice(0, -1), policy, events.at(-1)];
  })();
  for (const events of [swap(POLICY_DEFAULT), moved, ppcie.event_log.filter((e) => e.event !== 'gpu-policy-hash')]) {
    const result = await checkPpcie(fakeNras({ ueids: PPCIE_UEIDS }), { report: ppcieReport({ events }) });
    assert.equal(result.status, 'fail');
    assert.match(result.detail, /boot GPU record|gpu-attestation/);
  }
});

test('a single-GPU box still needs its boot record, even with a published GPU list', async () => {
  const block = nvidiaBlock(GPU_NONCE, { measuredSha: '0'.repeat(64) });

  const result = await checkFreshGpu({ report: report(block), nonce: NONCE, keysetDigest: KEYSET, ...fakeNras(), publishedGpu: { count: 1, nras_passed: true, reports: [{ ueid: '4370016311' }] } });

  assert.equal(result.status, 'fail');
  assert.match(result.detail, /RTMR3/);
});
