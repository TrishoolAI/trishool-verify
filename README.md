# trishool-verify

Check a Trishool box yourself, in one verdict. Nothing to trust on our side but the code here and
the public services it calls (Intel's PCCS through Phala's verifier, NVIDIA's attestation
service, the image registries, and this repository).

| Name | Line | What it proves | By |
|---|---|---|---|
| Hardware | `id-1` | the TDX quote verifies to Intel's root and binds `report_data`, and the box is not in TDX debug mode (bit 0 of `td_attributes`; FAIL `TDX debug mode is on: the host can read the box's memory`). Intel firmware (TCB status) is shown, e.g. `TCB OutOfDate`, never a failure, here and in receipts | `@phala/aci-verifier` |
| Fresh | `id-2` | the keyset → digest → statement → `report_data`, recomputed for **our** nonce | `@phala/aci-verifier` |
| Fresh | `id-3` | the keyset has not expired | `@phala/aci-verifier` |
| Private | `id-6.mlkem` | End to End Encrypted: one real sealed chat to the attested ML-KEM-768 key: the box that answered opened it with that key, and its signed receipt binds this request and answer | this tool |
| Private | `id-6` | Phala's channel check knows TLS and X25519 only: shown as `N/A` | `@phala/aci-verifier` |
| Keys | `id-5` | key custody: the key provider measured into RTMR3 (the `key-provider` event) is a KMS we trust: our own dstack KMS, or one on Phala's public KMS list. See [Key custody](#key-custody-id-5) | this tool |
| Code | `id-4` | the running compose is measured into RTMR3 and is on Trishool's published list | `@phala/aci-verifier` |
| Code | `release` | that release is on Trishool's published list, in full: its `app_compose` is published and hashes to the measured compose (or the box's own measured `app_compose` matches a published release's as Trishool admits it, below), and the box's MRTD and RTMR0..2 equal the published ones. See [Releases](#releases-no-pinning) | this tool |
| GPU | `gpu.fresh` | with `--gpu fresh`: NVIDIA signed the GPUs' evidence over a nonce derived from ours (NRAS v3, ES384 under NVIDIA's JWKS), and they are the same GPUs as the boot record measured into RTMR3: the UEIDs NVIDIA signed must equal the boot record's (shown as `same GPU as the boot record: PASS`; `--json` has both lists). On a CPU box it is `N/A`, not a failure: only when the measured boot has no GPU record (no `gpu-attestation` event in RTMR3), the measured compose reserves no GPU, and the box offers no GPU evidence. A multi-GPU box on Protected PCIe boots with dstack's GPU policy exactly `{"attest_gpu":false}` (measured in RTMR3, right after `compose-hash`) and so has no boot record: there every GPU must pass NVIDIA for our nonce, once each, and be exactly the GPUs (count and UEIDs) Trishool's list publishes for this box from its join proof, which NVIDIA passed. That rests on the platform's join proof, as the website's GPU row does; it is tested on a constructed 8-GPU fixture only, not yet on a live multi-GPU box | this tool |
| Model | `weights` | the weights hash the proven keyset names (`subject.manifest_hash`) is the one Trishool publishes for that model release on this box's type (`/v1/public/attestations`: `models[].box_manifests[]`, and the box's `box_type` in `boxes[]`), as the website's Check now Model row checks it. A keyset with no weights hash is `N/A` (the website shows "No weights hash"); a model release or box not on the list fails. `--json` has a `weights` object | this tool |
| Rebuild | `image:<name>` | each image the measured compose pins (and the engine the keyset names) is what its Dockerfile builds at the commit: see below. A release this machine has not seen before always gets this check, even with `--no-images` | this tool |

Each line reads the status, the check's plain name, its id in brackets, then what it checks:

```
PASS Hardware (id-1)              hardware quote verifies to the TEE vendor root and binds report_data
                                  TDX quote verified to the Intel root (TCB UpToDate)
PASS Fresh (id-2)                 keyset JCS → digest → statement → report_data recomputed for our nonce
PASS Fresh (id-3)                 keyset not expired (now < not_after)
```

The names are the website's (Check now's rows Hardware, Fresh, Private, Code, ZDR, GPU, Model; the
Receipts card's Signed and "Your bytes"; the Rebuild tab), and the lines come in that order. Checks
that one website row covers sit together under its name: `Fresh` is `id-2` and `id-3`, `Code` is
`id-4` and `release`. `Keys` (`id-5`) has no row on Check now; `ZDR` has no line here, it rests on
`Code`. Scripts can match either the name (`^FAIL Code `) or the id (`(release)`); `--json` keeps
each line's `id` and adds its `name`.

`VERIFIED` only when every line that ran passed. Exit code 0 = verified, 1 = not, 2 = usage (including a `--key-file`, `--report`, `--request` or `--answer` that cannot be read: one plain line, no stack trace).

## Run it

Node 22.15 or later. For the engine image, also `python3` (it re-applies our vLLM patch).

From npm (no clone):

```bash
npx @trishool/verify https://api.trishool.ai <model> --key-file ~/trishool-key.txt --gpu fresh
```

Until a stable release is out, the build from the `dev` branch is on the `dev` tag:
`npx @trishool/verify@dev …`. Its version names the commit it was built from
(`0.1.0-dev.<short sha>`).

Or from this repo:

```bash
git clone https://github.com/TrishoolAI/trishool-verify && cd trishool-verify
npm ci
node bin/trishool-verify.mjs https://api.trishool.ai <model> --key-file ~/trishool-key.txt --gpu fresh

# then, for a quick check (a new release still gets its images checked the first time):
node bin/trishool-verify.mjs https://api.trishool.ai <model> --key-file ~/trishool-key.txt --gpu fresh --no-images
```

No release hash to pin or update: the tool follows the releases Trishool publishes and checks them
(see [Releases](#releases-no-pinning)).

- `--key-file`: your API key, read from the file, never printed. One fresh nonce per run.
- `--gpu fresh`: also ask for fresh GPU evidence (rate-limited at 6 a minute per key).
- `--no-images`: skip the image check for releases whose images already passed on this machine (it
  downloads our layers: a few MB to ~20 MB per image). A release not seen before is checked anyway,
  and the output says `NEW release <name> (<hash>): images rebuilt from source: PASS`.
- `--state <file>`: where those passes are remembered (default `~/.cache/trishool-verify/seen.json`;
  delete it to check every image again).
- `--accept-compose <hash>` (repeat, optional): a stricter filter. Only the published releases you
  name pass; one you name that is not published still fails.
- `--json <file>` or `--json -`: the whole result as JSON: hashes and ids, never prompt or answer text.
- `--kms-url <url>` (repeat): our dstack KMS to ask for its root key. Default: the KMS list built
  in for the gateway you name (none for `api.trishool.ai`, where a root on no list fails as
  `unknown KMS`). For any other gateway, give `--kms-url` or `--accept-kms-root`, or a box on its
  own KMS shows `UNKNOWN`.
- `-h`, `--help`: the usage.
- `--accept-kms-root <hex>` (repeat): also trust this KMS root public key (SPKI DER, hex), like pap's
  `--accept-dstack-kms-root-public-key`.
- `--kms-offline`: fetch no KMS roots; trust only `--accept-kms-root`.
- `--report <saved.json> --nonce <hex>`: check a report you saved earlier, with the nonce you asked it
  for. Everything but `id-6.mlkem` runs (it needs a box serving now); the verdict says so.

## Releases (no pinning)

The box's release is followed from Trishool's public list, `GET <gateway>/v1/public/attestations`
(`references[]`), and checked, not trusted:

1. the compose hash measured into RTMR3 is on the list (an entry marked `retired` is not: it fails as
   "not on Trishool's list");
2. that entry publishes `app_compose`, and its SHA-256 is the measured compose hash (otherwise:
   "release not published in full");
3. the box's MRTD and RTMR0..2, read from the verified quote, equal the entry's;
4. the images that compose pins rebuild from their source (`image:*`). The first time this machine
   sees a compose, its images are checked even with `--no-images`; only a full pass is remembered
   (`--state`), so later quick runs skip them and a new release gets the full check on its own.

A compose that is not on the list itself passes the same way when the box's own `app_compose` (its
SHA-256 is the compose hash measured into RTMR3, which `id-4` proves) differs from a current,
approved entry's `app_compose` only in the fields that entry's `compose_rules` leave free: the same
rule Trishool admits boxes by, with the same answers (`test/fixtures/compose_match_v1.json`, shared
with the platform). Every other field must be equal; `allowed_envs` may add only the names the rules
list. Rules wider than any Trishool uses are ignored. A field the rules leave to another check (the
pre-launch script) must be what the box's published proof shows as reviewed, or the line fails. The
MRTD and RTMR0..2 are compared with that entry's. The line reads the same as for a listed compose;
`--json` keeps how it matched. Receipts (`receipt`) follow the same rule for `id-4` and
`receipt.release`.

If the list cannot be read, the line fails. `--json` has a `release` object (name, state, how the
compose matched) and `new_release` when a release was seen for the first time.

Only one image:

```bash
node bin/trishool-verify.mjs image ghcr.io/trishoolai/trishool-engine@sha256:<digest> [--commit <sha>]
```

## Check one answer's receipt

Every answer carries a receipt the box signed. This checks one yourself: the platform's own verdict
(`GET /v1/receipts/{id}` returns its checks) is not used, only the receipt and the public records
it names. No API key needed.

```bash
node bin/trishool-verify.mjs receipt https://api.trishool.ai rcpt-<id>
node bin/trishool-verify.mjs receipt https://api.trishool.ai saved-receipt.json --request body.json --answer answer.json
node bin/trishool-verify.mjs receipt https://api.trishool.ai rcpt-<id> --request-sha256 <x-trishool-request-sha256>
```

The chain it walks: receipt → signed by the box's session key → that key is bound into
`report_data` → which is inside a TDX quote that verifies to Intel's root → whose RTMR3 measures
an approved compose.

| Name | Line | What it proves | By |
|---|---|---|---|
| Signed | `receipt.format` | a well-formed v2 `trishool-receipt` (every field, types, `received ≤ first token ≤ finished`) | this tool |
| Signed | `receipt.signature` | Ed25519 by the session key over the canonical JSON without `signature`, as the miner repo's `docs/box_protocol_v1.md` §"Receipt v2" says; `key_id` = first 32 hex of SHA-256(session key) | this tool |
| Signed | `receipt.key` | the receipt's `key_id`, `session_id` and `model_release_id` are the key and release the quote binds | this tool |
| Hardware | `id-1` | the box's TDX quote verifies to Intel's root and holds the `report_data` recomputed in `id-2`; a box in TDX debug mode fails, as the platform's receipt check does | `@phala/aci-verifier` |
| Fresh | `id-2` | `report_data` recomputed from the challenge nonce, session key, release and engine (§"Evidence binding", binding 1 or 2) = the attestation id the receipt names | this tool |
| Fresh | `id-3` | the attestation was in force when the answer was served: verdict pass, admitted before `received_at`, not revoked before `finished_at` (the platform's record of those times) | this tool |
| Keys | `id-5` | key custody, as for a box (above) | this tool |
| Code | `id-4` | the event log replays to the quote's RTMR3 and names an approved compose on Trishool's list | `@phala/aci-verifier` |
| Code | `receipt.release` | `box.box_release_id` is a published reference with the measured compose, approved when the answer was served | this tool |
| Model | `receipt.weights` | `weights_manifest_hash` is a published manifest of the model release (`/v1/public/attestations` `models[].box_manifests[].manifest_hash`) and what the box reported at attestation | this tool |
| Your bytes | `receipt.request` | with `--request <file>`: SHA-256 of the file = `req_sha256`. Give the exact bytes you sent (for a sealed request, the plaintext JSON you sealed). Or `--request-sha256 <hex>`: a hash you were given, such as the `x-trishool-request-sha256` header a reseller proxy returns (it does not keep the plaintext) | this tool |
| Your bytes | `receipt.answer` | with `--answer <file>`: `resp_sha256` recomputed (choice 0's text, `\n`, the canonical JSON of its tool calls). A chat completion JSON is read as such; any other file is the answer text, exactly as saved (no trailing newline added or removed) | this tool |

`RECEIPT VERIFIED` only when every line that ran passed (`--request`/`--answer` lines are `SKIP`
without the files). Exit code 0 = verified, 1 = not, 2 = usage. The receipt can be an id or a
file: a saved `/v1/receipts/{id}` answer or the bare receipt. `--accept-compose`, `--kms-url`,
`--accept-kms-root`, `--kms-offline` and `--json` work as above.

What it leaves to the platform: the challenge nonce in `id-2` was the platform's, so it shows the
quote was made for this session key, not when; the admitted/revoked times in `id-3` are the
platform's record. To check the images the compose pins, run `trishool-verify image` on each.

## The image check

For each image, pinned by digest (every manifest and blob is checked against its digest):

1. **Which commit.** The platform's build record if it has one; else the image's own
   `org.opencontainers.image.revision` label; else a tag that names a commit (`d16-1f822ec`);
   else `--commit`. The output says which. Label and tag are only hints: step 4 is the proof.
2. **Base.** The image's first layers must be the pinned base image's layers, by diff id
   (`vllm/vllm-openai@sha256:626d…` for the engine, `python:3.12-slim@sha256:4a68…` for the agent,
   the engine image for training).
3. **History and config.** Each of our layers lines up with the Dockerfile instruction that made it.
   Environment, user, workdir, entrypoint, cmd, ports and labels are the base's plus what the
   Dockerfile sets, nothing else (the two labels our build adds must name this commit and repo).
4. **Every file in our layers**, one of:
   - **same**: byte-equal (sha256) to the repo file the `COPY` names at that commit;
     our own Python package in the agent's venv against `src/`; the vLLM file our patch changes,
     re-made here: vLLM's file at the revision the pinned base names (vLLM's CPU image names none:
     then the release tag of the version the build's own check requires, `--vllm-version`), with
     `image/patch_hidden_states_cpu.py` from the commit run on it;
   - **explained**, with the reason, for example: a third-party Python file matching its package's
     `RECORD` (versions pinned in `uv.lock`; the wheel is not re-downloaded); a Debian/Ubuntu package
     file matching dpkg's `md5sums` (package name and version are reported; how Ubuntu compiled it
     cannot be checked), also under merged `/usr` (dpkg lists `/lib/x`, the layer holds `usr/lib/x`);
     `update-alternatives` links its record in the layer names, to a package's file; Python bytecode
     whose header names a source of the right size, the source in our layers or in the
     digest-pinned base (read only when needed: a CPU engine check downloads the vLLM CPU base);
     the bytecode itself is not compared; dpkg/apt/debconf records and install logs; account files
     after `useradd`;
     removals the step's `rm` or `pip uninstall` asks for;
   - **differs**, **missing** or **unexplained**: the image fails, and each one is listed.

Run on 20 Dec 2026 against the dev and production images, every file was same or explained.
Two harmless leftovers are reported as notes: an empty `/tmp/uv-*.lock`, and bytecode the engine
build's flag check leaves in `/tmp`.

## Key custody (id-5)

The box's keys come from a dstack KMS, and the box measures which one into RTMR3 (a `key-provider`
event naming the KMS root public key). `id-5` passes only when that root is one we trust:

- **our own dstack KMS**: its root from `GetMeta` on our KMS URL (`ca_pubkey`, which must equal the
  key in its `ca_cert`; if we list more than one URL, they must all agree);
- **Phala's KMS**: a `ca_pubkey` on https://cloud-api.phala.com/api/v1/kms;
- **a root you pin** with `--accept-kms-root`.

Both lists are fetched at run time. If a source cannot be read and the root is not in the others,
the line fails as `UNKNOWN` and names the source: it never passes on a fetch failure. A root in none
of them fails as `unknown KMS`. `id-5` runs only after `id-1`..`id-4` pass (that is what makes the
event log trustworthy).

Our KMS answers over RA-TLS, with its own CA, so `GetMeta` is read without a web certificate check.
What it tells you is "the root our KMS reports now"; to rely on nothing online, pin the root with
`--accept-kms-root` and `--kms-offline`.

## What it does not prove

- **Key custody (`id-5`)** shows which KMS holds the keys, not how that KMS guards them: that rests
  on the KMS's own attestation, which this tool does not check.
- **Third-party binaries** (vLLM's base, Python, Ubuntu packages, wheels) are checked to be the pinned
  upstream ones, not rebuilt from source.
- **Bytecode and package-manager records** are explained by rule, not byte-compared.
- **Images**: a pass means the bytes match the commit's sources and Dockerfile. It does not rebuild
  them; the website's "Rebuild it yourself" page covers that.

## Where the repository files come from

The images are built from the miner repository, so the image check reads its Dockerfiles and
sources there: on GitHub (https://github.com/TrishoolAI/trishool-miner, public), or from a local
clone with `--repo <dir>` (no network; `git fetch` first so the release commit is in it).

## Tests

```bash
npm test
```

Everything outside (registries, NVIDIA, the gateway, GitHub) is faked; the live runs are in the
pull request that added this tool. `test/fixtures/` holds copies of the miner repo's Dockerfiles and
spec vectors, and GPU evidence saved from a live box (public evidence, no prompt text). `@phala/aci-verifier` (Apache-2.0), `@noble/post-quantum` and
`@noble/ciphers` (MIT) are its only dependencies.
