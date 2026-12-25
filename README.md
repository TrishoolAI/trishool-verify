# trishool-verify

**Check a Trishool box, or one answer's receipt, yourself.** One command, one verdict, no trust
in Trishool needed beyond the code in this repository and public services (Intel, NVIDIA,
GitHub, the image registries and a public list of key services).

Trishool runs AI models inside Intel TDX secure boxes. This tool proves, from your own machine,
that a box is genuine Intel TDX hardware, runs code Trishool has published, serves the published
model weights, and that your request was sealed so only that box could read it.

**Who it is for:** customers, partners, auditors and anyone who wants to check a box or a
receipt without taking our word for it.

Full guide: https://trishool.ai/docs/providers/verify

In this README: [Quick start](#quick-start), [the three commands](#the-three-commands),
[reading the result](#reading-the-result), [running it on a schedule](#run-it-on-a-schedule).

## Quick start

You need Node 22.15 or later, and for a box check a Trishool API key
([get one](https://trishool.ai/docs/providers/get-access)).

```bash
# Check a box serving a model (needs your Trishool API key in a file)
npx @trishool/verify https://api.trishool.ai <model> --key-file ~/trishool-key.txt

# Check one answer's receipt (no API key needed)
npx @trishool/verify receipt https://api.trishool.ai rcpt-<id>

# Check one image against its source
npx @trishool/verify image ghcr.io/trishoolai/trishool-engine@sha256:<digest>
```

`<model>` is a model id from the API's model list. The key file holds only your API key; it is
read, used for one fresh check, and never printed.

A box check ends with `VERDICT: VERIFIED` and exit code 0. It takes about 3 minutes; with
`--no-images`, about 15 seconds. It sends one small sealed request (a few tokens).

## The three commands

### `box`: is this box what it claims to be?

```bash
npx @trishool/verify https://api.trishool.ai <model> --key-file <file> [--gpu fresh] [--no-images]
```

Asks the API for a fresh proof made for a random nonce chosen on your machine, then checks:

| Line | Passes when |
|---|---|
| Hardware | the proof is a real Intel TDX quote that chains to Intel's root, and debug mode is off |
| Fresh | the proof was made for your nonce and the box's keys are still in force |
| Private | a real sealed request to the box's attested key was opened by that box, and its signed receipt matches |
| Keys | the service that gave the box its keys is on a trusted list fetched at run time, or one you pinned |
| Code | the code that booted is measured into the quote and is a release Trishool publishes in full. If the box ran a script before launch, it is one Trishool reviewed |
| GPU | with `--gpu fresh`: NVIDIA signed fresh evidence over your nonce for the GPUs the box booted with |
| Model | the weights hash in the proof is the one Trishool publishes for that model |
| Rebuild | each image the box runs matches what its Dockerfile builds from public source |

The image check downloads a few MB to about 20 MB per image. `--no-images` skips it for releases
already checked on this machine; a release it has not seen before is always checked.

### `receipt`: was this answer served by a proven box?

```bash
npx @trishool/verify receipt https://api.trishool.ai <rcpt-id | receipt.json> \
  [--request body.json | --request-sha256 <hex>] [--answer answer.json]
```

Every answer carries a receipt signed by the box. This walks the chain: receipt, signed by the
box's session key, bound into an Intel TDX quote, measuring a published release. Add
`--request` and `--answer` (the exact bytes you sent and got) to check they are the ones the
receipt names. No API key needed.

A receipt keeps the model name it was signed with. If the model was renamed later, its weights
still check against the hash Trishool publishes for that release under the earlier name, and the
Model line says so.

### `image`: does this image match its source?

```bash
npx @trishool/verify image <registry/repo@sha256:digest> [--commit <sha>]
```

Checks every file in the image's own layers against the source in
[trishool-miner](https://github.com/TrishoolAI/trishool-miner) at that commit. The image must be
pinned by digest.

## Reading the result

Each line reads `STATUS Name (id)  what it checks`:

| Status | Meaning |
|---|---|
| `PASS` | checked and holds |
| `FAIL` | checked and does not hold; the line says why |
| `UNKNOWN` | could not be checked (for example a service was unreachable); counts as not verified |
| `N/A` | does not apply to this box (for example GPU on a CPU box) |
| `SKIP` | not asked for (for example `--request` without a file) |

The last line is the verdict: `VERIFIED`, `RECEIPT VERIFIED` or `IMAGE MATCHES ITS SOURCE` only
when every line that ran passed. Anything else reads `NOT VERIFIED`.

| Exit code | Meaning |
|---|---|
| `0` | verified |
| `1` | not verified |
| `2` | usage error (bad flag, unreadable file) |

`--json <file>` (or `--json -`) writes the full result for scripts: hashes and ids, never prompt
or answer text. `--help` lists every option.

## Run it on a schedule

One check proves a box today. To keep proving it, run the box check from cron, GitHub Actions or
a Kubernetes CronJob and alert when the exit code is not 0. Ready-made templates:
[Automate it](https://trishool.ai/docs/providers/automate). To have a coding agent install and test the monitor for
you: [Set it up with an agent](https://trishool.ai/docs/providers/agent).

## What it does not prove

- How the key service guards the keys it holds: only which service it is.
- Third-party parts of the images (the base image, Python, OS packages) are checked to be the
  pinned upstream ones, not rebuilt from source.
- The image check compares bytes with the source; it does not rebuild the image.

## From source

```bash
git clone https://github.com/TrishoolAI/trishool-verify && cd trishool-verify
npm ci
node bin/trishool-verify.mjs --help
npm test
```

The image check for the engine image also needs `python3`.

## Security

Found a security problem? Please do not open a public issue. Report it privately through
GitHub: see [SECURITY.md](SECURITY.md).

## License

MIT. See [LICENSE](LICENSE).
