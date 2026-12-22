#!/usr/bin/env node
// trishool-verify: check a Trishool box yourself, in one verdict. Two forms:
//   trishool-verify <gateway-url> <model> --key-file <path> [--gpu fresh] [--no-images] [--state <file>]
//   trishool-verify <gateway-url> <model> --report <saved.json> --nonce <hex> [--gpu fresh] …
//   trishool-verify image <image@sha256:…> [--commit <sha>] [--build-arg K=V]…
//   trishool-verify receipt <api-base> <receipt-id | receipt.json> [--request <file> | --request-sha256 <hex>] [--answer <file>]
// No release pin is needed: the box's release must be on the gateway's published list, in full,
// and a release this machine has not seen gets its images checked even under --no-images.
// Exit 0 only when every check that ran passed; 1 otherwise; 2 on a usage error. The API key is
// read from a file and never printed. --json writes the full result (hashes and ids, never
// prompt or answer text); "-" prints it instead of the table.

import { readFileSync, writeFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { verifyBox, imageDetail } from '../src/verify.mjs';
import { fileState, DEFAULT_STATE } from '../src/seen.mjs';
import { verifyReceipt } from '../src/receipt.mjs';
import { checkImage } from '../src/image/check.mjs';
import { createRegistry } from '../src/image/registry.mjs';
import { gitSource, githubSource } from '../src/image/source.mjs';
import { showLine } from '../src/names.mjs';

const USAGE = `usage:
  trishool-verify <gateway-url> <model> --key-file <path> [--gpu fresh] [--no-images] [--state <file>]
                  [--kms-url <our KMS>]… [--accept-kms-root <hex>]… [--kms-offline] [--accept-compose <hash>]…
                  [--commit <sha>] [--repo <miner-clone>] [--python <path>] [--json <file|->]
  trishool-verify <gateway-url> <model> --report <saved-report.json> --nonce <hex it was fetched with> [same options]
  trishool-verify image <registry/repo@sha256:…> [--commit <sha>] [--build-arg K=V]… [--dockerfile <path>]
                  [--repo <miner-clone>] [--python <path>] [--json <file|->]
  trishool-verify receipt <api-base> <receipt-id | receipt.json> [--request <file> | --request-sha256 <hex>] [--answer <file>]
                  [--accept-compose <hash>]… [--kms-url <our KMS>]… [--accept-kms-root <hex>]… [--kms-offline] [--json <file|->]
  trishool-verify --help

No release pin is needed: the box's release must be on the gateway's published list
(/v1/public/attestations), with its compose text and OS measurements, and its images must
rebuild from source. A release not seen on this machine before gets the image check even
with --no-images; passes are remembered in --state (default ${DEFAULT_STATE}).
--accept-compose is optional: it narrows the published list to the hashes you name.

Each line reads STATUS, the check's plain name (the website's), its id in brackets, then what it checks,
in the website's order:
  Hardware (id-1)            a real Intel TDX machine: the quote chains to Intel's root
  Fresh (id-2, id-3)         the proof names your nonce and the box's keys; the keys are still in force
  Private (id-6.mlkem)       only this box could read your request (id-6, Phala's TLS/X25519 check, is N/A)
  Keys (id-5)                the box's private keys come from a key service we name (our KMS or Phala's)
  Code (id-4, release)       the code that booted is measured, and is a release on Trishool's published list
  GPU (gpu.fresh)            NVIDIA signed a fresh report over your nonce, for the GPUs the box booted with
  Model (weights)            the weights hash in the proof is the published one for this model on this box type
  Rebuild (image:*)          each image the box runs rebuilds from Trishool's public source
Receipts add Signed (receipt.format, receipt.signature, receipt.key), Model (receipt.weights) and
Your bytes (receipt.request, receipt.answer); their Code includes receipt.release. ZDR rests on Code.
--json keeps each check's id and adds its name.`;

let parsed;
try {
  parsed = parseArgs({
    allowPositionals: true,
    options: {
      'key-file': { type: 'string' },
      report: { type: 'string' },
      nonce: { type: 'string' },
      'accept-compose': { type: 'string', multiple: true, default: [] },
      gpu: { type: 'string' },
      'no-images': { type: 'boolean', default: false },
      'kms-url': { type: 'string', multiple: true, default: [] },
      'accept-kms-root': { type: 'string', multiple: true, default: [] },
      'kms-offline': { type: 'boolean', default: false },
      commit: { type: 'string' },
      'build-arg': { type: 'string', multiple: true, default: [] },
      dockerfile: { type: 'string' },
      repo: { type: 'string' },
      python: { type: 'string' },
      request: { type: 'string' },
      'request-sha256': { type: 'string' },
      state: { type: 'string' },
      help: { type: 'boolean', short: 'h', default: false },
      answer: { type: 'string' },
      json: { type: 'string' },
      quiet: { type: 'boolean', default: false },
    },
  });
} catch (error) {
  console.error(`${error.message}\n${USAGE}`);
  process.exit(2);
}
const { values, positionals } = parsed;
if (values.help) {
  console.log(USAGE);
  process.exit(0);
}
const log = values.quiet || values.json === '-' ? () => {} : (m) => console.error(`  … ${m}`);

// The images are built from the miner repo: read it on GitHub, or from a local clone (--repo).
function source() {
  return values.repo ? gitSource(values.repo) : githubSource('TrishoolAI/trishool-miner');
}

// A file named on the command line that cannot be read (or a --report that is not JSON) is a usage
// error: one plain line and exit 2, never a stack trace. The key file's content is never shown.
function given(flag, read) {
  const path = values[flag];
  try {
    return read(path);
  } catch (error) {
    const why = error.code === 'ENOENT' ? 'no such file' : error.code === 'EACCES' ? 'permission denied' : error.code === 'EISDIR' ? 'it is a directory' : error instanceof SyntaxError ? 'not JSON' : (error.code ?? 'unreadable');
    console.error(`cannot read --${flag} ${path}: ${why}\n${USAGE}`);
    process.exit(2);
  }
}

const imageOptions = { registry: createRegistry(), source: source(), python: values.python };
const show = showLine;

let result;
let verified;
if (positionals[0] === 'image') {
  const ref = positionals[1];
  if (!ref || !/@sha256:[0-9a-f]{64}$/.test(ref)) {
    console.error(`the image must be pinned by digest\n${USAGE}`);
    process.exit(2);
  }
  const buildArgs = Object.fromEntries(values['build-arg'].map((a) => [a.slice(0, a.indexOf('=')), a.slice(a.indexOf('=') + 1)]));
  result = await checkImage({ ref, commit: values.commit, commitSource: values.commit ? 'given (--commit)' : undefined, buildArgs, dockerfile: values.dockerfile, ...imageOptions, log });
  verified = result.status === 'pass';
  if (values.json !== '-') {
    console.log(show({ id: `image:${ref.split('@')[0].split('/').pop()}`, title: ref, status: result.status, detail: imageDetail(result) }));
    for (const p of result.problems) console.log(`     ! ${p}`);
    for (const n of result.notes) console.log(`     note: ${n}`);
    console.log(`VERDICT: ${verified ? 'IMAGE MATCHES ITS SOURCE' : 'IMAGE NOT VERIFIED'}`);
  }
} else if (positionals[0] === 'receipt') {
  const [, api, which] = positionals;
  if (!api || !which || !/^https?:\/\//.test(api)) {
    console.error(USAGE);
    process.exit(2);
  }
  if (values['request-sha256'] !== undefined && (values.request || !/^(0x|sha256:)?[0-9a-fA-F]{64}$/.test(values['request-sha256']))) {
    console.error(`--request-sha256 takes 64 hex characters, and not with --request\n${USAGE}`);
    process.exit(2);
  }
  let receipt;
  let receiptId;
  try {
    if (/^rcpt-[0-9A-Za-z]+$/.test(which)) receiptId = which;
    else {
      const file = JSON.parse(readFileSync(which, 'utf8'));
      receipt = file?.receipt && file?.checks ? file.receipt : file; // a saved /v1/receipts/{id} answer, or the bare receipt
    }
  } catch (error) {
    console.error(`could not read the receipt ${which}: ${error.message}\n${USAGE}`);
    process.exit(2);
  }
  result = await verifyReceipt({
    api, receipt, receiptId,
    request: values.request ? given('request', readFileSync) : undefined,
    requestSha256: values['request-sha256'],
    answer: values.answer ? given('answer', readFileSync) : undefined,
    acceptedComposeHashes: values['accept-compose'].map((h) => h.toLowerCase().replace(/^0x/, '')),
    ownKmsUrls: values['kms-url'], acceptKmsRoots: values['accept-kms-root'], kmsOffline: values['kms-offline'], log,
  });
  verified = result.verified;
  if (values.json !== '-') {
    console.log(`receipt ${result.receipt_id ?? which} · attestation ${result.attestation_id?.slice(0, 16) ?? '?'}… · ${result.api}`);
    for (const l of result.lines) console.log(show(l));
    for (const n of result.notes) console.log(`     note: ${n}`);
    console.log(`VERDICT: ${verified ? 'RECEIPT VERIFIED' : 'RECEIPT NOT VERIFIED'}`);
  }
} else {
  const [gateway, model] = positionals;
  if (!gateway || !model || !(values['key-file'] || values.report)) {
    console.error(USAGE);
    process.exit(2);
  }
  if (values.gpu !== undefined && values.gpu !== 'fresh') {
    console.error('--gpu takes one value: fresh');
    process.exit(2);
  }
  result = await verifyBox({
    gateway, model,
    apiKey: values['key-file'] ? given('key-file', (path) => readFileSync(path, 'utf8').trim()) : undefined,
    savedReport: values.report ? given('report', (path) => JSON.parse(readFileSync(path, 'utf8'))) : undefined,
    nonce: values.nonce,
    acceptedComposeHashes: values['accept-compose'].map((h) => h.toLowerCase().replace(/^0x/, '')),
    ownKmsUrls: values['kms-url'], acceptKmsRoots: values['accept-kms-root'], kmsOffline: values['kms-offline'],
    gpu: values.gpu, images: !values['no-images'], commit: values.commit, imageOptions, log,
    state: fileState(values.state ?? DEFAULT_STATE),
  });
  verified = result.verified;
  if (values.json !== '-') {
    console.log(`box ${result.server_id ?? '?'} · model ${model} · ${result.gateway} · our nonce ${result.nonce?.slice(0, 16)}…`);
    for (const l of result.lines) console.log(show(l));
    for (const image of result.images) for (const p of image.problems) console.log(`     ! ${image.image.split('/').pop().slice(0, 40)}: ${p}`);
    for (const n of [...result.notes, ...result.images.flatMap((i) => i.notes ?? [])]) console.log(`     note: ${n}`);
    const fresh = result.new_release;
    if (fresh) console.log(`NEW release ${fresh.name ?? '(unnamed)'} (${fresh.compose_hash.slice(0, 8)}): images rebuilt from source: ${fresh.images.toUpperCase()}${fresh.images === 'pass' ? `; remembered in ${result.state_file}` : '; not remembered'}`);
    const what = result.saved_report ? (verified ? 'SAVED REPORT VERIFIED (the live channel check id-6.mlkem was not run)' : 'SAVED REPORT NOT VERIFIED') : verified ? 'VERIFIED' : 'NOT VERIFIED';
    console.log(`VERDICT: ${what}`);
  }
}
if (values.json === '-') console.log(JSON.stringify(result, null, 2));
else if (values.json) writeFileSync(values.json, `${JSON.stringify(result, null, 2)}\n`);
process.exit(verified ? 0 : 1);
