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
