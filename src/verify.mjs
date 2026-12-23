// trishool-verify's combined run against a gateway: one report for our own nonce, checked by
// @phala/aci-verifier (id-1..id-5); our ML-KEM channel (id-6.mlkem); fresh GPU evidence when asked
// (gpu.fresh); every image the measured compose pins, against the miner repository; and key
// custody (id-5: our KMS or a Phala KMS), in place of Phala's "not implemented". One verdict:
// VERIFIED only if every check that ran passed. Nothing here stores prompt or answer text.

import { randomBytes } from 'node:crypto';
import { reportTranscript } from '@phala/aci-verifier';
import { checkChannel as mlkemCheck } from './mlkem/check.mjs';
import { checkFreshGpu as freshGpuCheck } from './gpu.mjs';
import { checkImage as imageCheck } from './image/check.mjs';
import { checkKeyCustody as custodyCheck } from './custody.mjs';
import { checkRelease, followedHashes } from './release.mjs';
import { apartDifferences, checkPreLaunch, matchCompose, matchTargets, preLaunchRefusal, preLaunchWords, publishedPreLaunch, sha256Hex } from './compose.mjs';
import { named } from './names.mjs';
import { checkWeights } from './model.mjs';
import { withDebugCheck } from './debug.mjs';

// The dstack KMS named for each gateway (GetMeta answers its root). An empty list means no KMS
// is named for that gateway, so a root on no list there is an unknown KMS, not "UNKNOWN: no URL
// given". Other gateways: pass --kms-url.
export const OWN_KMS = {
  'https://api.trishool.ai': [],
};
// A compose that is no list entry: never equal to a measured hash, so id-4 fails rather than
// passing unpinned when nothing is published.
const NOTHING_PUBLISHED = 'none-published';

const TIMEOUT_MS = 120_000;
const PHALA_REQUIRED = ['id-1', 'id-2', 'id-3', 'id-4'];

/** Every image a compose's docker_compose_file names, in order, each once. */
export function imagesOfCompose(appCompose) {
  const file = JSON.parse(appCompose).docker_compose_file ?? '';
  const seen = [];
  for (const m of file.matchAll(/^\s*["']?image["']?:\s*["']?([^"'\s#]+)/gm)) if (!seen.includes(m[1])) seen.push(m[1]);
  return seen;
}

const nameOf = (ref) => ref.split('@')[0].split('/').pop();

/**
 * The published release the report's own app-compose matches by content, when its hash is on no
 * list (and in --accept-compose, if given): {hash, target, problem}. A field the release's rules
 * leave to another check (the pre-launch script) must pass as enforced admission judges the box's
 * published proof (preLaunchRefusal: `allowed` with that script's sha256, or `none` for no script);
 * otherwise `problem`.
 */
export function contentMatch({ report, references, accepted, given, publicList, serverId }) {
  const text = report.attestation?.evidence?.app_compose;
  if (references === undefined || typeof text !== 'string') return null;
  const hash = sha256Hex(text);
  if (accepted.includes(hash) || (given.length && !given.includes(hash))) return null;
  const { target } = matchCompose(text, hash, matchTargets(references));
  if (!target) return null;
  if (apartDifferences(text, target).length === 0) return { hash, target, problem: null };
  const shown = publishedPreLaunch(publicList, serverId);
  const code = preLaunchRefusal(shown, text);
  return { hash, target, problem: code ? preLaunchWords(code, shown) : null };
}

export async function verifyBox(options) {
  const {
    gateway, model, apiKey, gpu, images = true, commit,
    fetch = globalThis.fetch,
    transcriptOf = reportTranscript,
    checkChannel = mlkemCheck,
    checkFreshGpu = freshGpuCheck,
    checkImage = imageCheck,
    checkKeyCustody = custodyCheck,
    imageOptions = {},
    log = () => {},
  } = options;
  const base = gateway.replace(/\/+$/, '');
  const notes = [];
  const lines = [];
  const result = { gateway: base, model, lines, notes, images: [] };

  // The release is followed, not pinned: Trishool's published list, checked by the release line.
  const given = options.acceptedComposeHashes ?? [];
  const listUrl = `${base}/v1/public/attestations`;
  let references;
  let publicList = {};
  let listError;
  try {
    const answer = await fetch(listUrl, { signal: AbortSignal.timeout(TIMEOUT_MS) });
    if (!answer.ok) throw new Error(`HTTP ${answer.status}`);
    const list = await answer.json();
    if (!Array.isArray(list.references)) throw new Error('no references[]');
    references = list.references;
    publicList = list;
  } catch (error) {
    listError = error.message;
  }
  const accepted = followedHashes(references, given);
  notes.push(given.length
    ? `releases: Trishool's list (${listUrl}), narrowed by your --accept-compose to ${accepted.length} compose hash(es)`
    : `releases: followed from Trishool's list (${listUrl}), ${accepted.length} compose hash(es); no pin needed, the release line checks the box's against it`);
  result.accepted_compose_hashes = accepted;

  // 1. Our report, for our nonce, checked by Phala's verifier. A saved report must come with the
  //    nonce it was asked for: without it nothing shows the report is fresh.
  const saved = options.savedReport !== undefined;
  if (saved && !/^[0-9a-f]{64}$/.test(options.nonce ?? '')) throw new Error('a saved report needs the nonce it was fetched with (--nonce)');
  const nonce = options.nonce ?? randomBytes(32).toString('hex');
  result.nonce = nonce;
  result.saved_report = saved;
  let report = options.savedReport;
  if (!saved) {
    log('report: fetching for our nonce');
    const url = `${base}/v1/aci/attestation?model=${encodeURIComponent(model)}&nonce=${nonce}${gpu === 'fresh' ? '&gpu=fresh' : ''}`;
    const answer = await fetch(url, { headers: { Authorization: `Bearer ${apiKey}` }, signal: AbortSignal.timeout(TIMEOUT_MS) });
    result.report_http = answer.status;
    if (!answer.ok) {
      lines.push({ id: 'report', title: 'attestation report for our nonce', status: 'fail', detail: `HTTP ${answer.status} ${(await answer.text()).slice(0, 200)}` });
      return finish();
    }
    report = await answer.json();
  } else {
    notes.push('saved report: checked as it was fetched; how fresh it is depends on when its nonce was asked for');
  }
  result.server_id = report.trishool?.server_id ?? null;
  // A compose on no list passes when its measured text matches a published release's as admission
  // matches it: its hash is then given to id-4, which proves RTMR3 measured exactly that text.
  const content = contentMatch({ report, references, accepted, given, publicList, serverId: result.server_id });
  const followed = content ? [...accepted, content.hash] : accepted;
  const pinned = followed.length ? followed : [NOTHING_PUBLISHED];
  log('report: @phala/aci-verifier');
  const transcript = await transcriptOf(report, nonce, { online: true, acceptedComposeHashes: pinned });
  // Hardware fails on a TDX debug TD (the website's and the platform's rule), read from the verified quote.
  transcript.lines = transcript.lines.map((l) => (l.id === 'id-1' ? withDebugCheck(l, report.attestation?.evidence?.quote) : l));
  result.compose_hash = transcript.composeHash ?? null;
  for (const l of transcript.lines) {
    if (l.id === 'id-5') continue;
    if (l.id === 'id-6') {
      lines.push({ ...l, status: 'n/a', detail: '@phala/aci-verifier knows TLS and X25519 E2EE only; our channel is ML-KEM: see Private (id-6.mlkem)' });
    } else {
      lines.push({ ...l, by: '@phala/aci-verifier' });
    }
  }
  const phalaOk = PHALA_REQUIRED.every((id) => transcript.lines.some((l) => l.id === id && l.status === 'pass'));

  // The release: on Trishool's list, with its compose text and OS measurements published.
  const release = checkRelease({ composeHash: transcript.composeHash, quote: report.attestation?.evidence?.quote, references, listError, listUrl, given, content });
  lines.push({ id: release.id, title: release.title, status: release.status, detail: release.detail, by: 'trishool-verify' });
  result.release = { status: release.status, ...release.evidence };

  // The pre-launch script, on every box (listed compose or not): the published status judged as
  // enforced admission judges it (shared vectors pre_launch_v1.json), against the measured compose.
  const preLaunch = checkPreLaunch({ publicList, serverId: result.server_id, appCompose: report.attestation?.evidence?.app_compose, listError });
  lines.push({ id: preLaunch.id, title: preLaunch.title, status: preLaunch.status, detail: preLaunch.detail, by: 'trishool-verify' });
  result.pre_launch = { status: preLaunch.status, ...preLaunch.evidence };

  // id-5: the key provider in RTMR3 (authentic once id-1 and id-4 pass) is a KMS we trust.
  const ownKmsUrls = options.ownKmsUrls?.length ? options.ownKmsUrls : OWN_KMS[base] ?? [];
  const noOwnKms = !options.ownKmsUrls?.length && Array.isArray(OWN_KMS[base]) && OWN_KMS[base].length === 0;
  if (!phalaOk) {
    lines.push({ id: 'id-5', title: 'private-key custody: the key provider measured into RTMR3 is our KMS or a Phala KMS', status: 'fail', detail: 'not checked: Hardware, Fresh and Code (id-1..id-4) did not all pass', by: 'trishool-verify' });
  } else {
    log('custody: key providers');
    const custody = await checkKeyCustody({ report, ownKmsUrls, noOwnKms, acceptRoots: options.acceptKmsRoots ?? [], offline: options.kmsOffline ?? false, fetch });
    lines.push({ ...custody, by: 'trishool-verify' });
    result.custody_evidence = custody.evidence;
  }

  // 2. Our ML-KEM channel: one sealed chat to the attested key (its own fresh report).
  if (saved) {
    lines.push({ id: 'id-6.mlkem', title: 'the channel actually used is bound to the attested keyset', status: 'skip', detail: 'not run: it sends one sealed request, so it needs a box serving now', by: 'trishool-verify' });
  } else {
    log('channel: ML-KEM sealed request');
    const channel = await checkChannel({ base, model, apiKey, acceptedComposeHashes: pinned, fetch });
    lines.push({ ...channel.line, by: 'trishool-verify' });
    result.channel_evidence = channel.evidence;
  }

  // 3. Fresh GPU evidence, only on a report Phala verified (its RTMR3 replay backs the boot record).
  if (gpu === 'fresh') {
    if (!phalaOk) {
      lines.push({ id: 'gpu.fresh', title: 'fresh GPU evidence over our nonce', status: 'fail', detail: 'not checked: Hardware, Fresh and Code (id-1..id-4) did not all pass', by: 'trishool-verify' });
    } else {
      log('gpu: NVIDIA NRAS');
      const listed = (publicList.boxes ?? []).find((b) => b.box_id === result.server_id);
      const line = await checkFreshGpu({ report, nonce, keysetDigest: transcript.verification.workloadKeysetDigest, publishedGpu: listed?.attestation?.gpu ?? null });
      lines.push({ ...line, by: 'trishool-verify' });
      result.gpu_evidence = line.evidence;
    }
  }

  // Model (weights): the weights hash the proven keyset names = the published one (the website's Model row).
  const weights = checkWeights({
    subject: report.attestation?.workload_keyset?.subject, serverId: result.server_id,
    models: publicList.models, boxes: publicList.boxes, listError, keysetProven: phalaOk,
  });
  lines.push({ ...weights, by: 'trishool-verify' });
  result.weights = { status: weights.status, ...weights.evidence };
  delete lines[lines.length - 1].evidence;

  // 4. The images the measured compose pins (id-4 proves the compose), plus the engine the keyset
  //    names. A compose this machine has not seen pass before gets them even under --no-images
  //    (a new release gets the full proof the first time); only a full pass is remembered.
  const compose = report.attestation?.evidence?.app_compose;
  const composeHash = transcript.composeHash ? String(transcript.composeHash).toLowerCase() : undefined;
  const state = options.state ?? null;
  result.state_file = state?.path ?? null;
  if (phalaOk && compose && composeHash) {
    const refs = imagesOfCompose(compose);
    const engineRef = refs.find((r) => nameOf(r) === 'trishool-engine');
    const running = report.attestation.workload_keyset?.subject?.engine?.digest;
    if (engineRef && running && !engineRef.endsWith(`@${running}`)) {
      refs.push(`${engineRef.split('@')[0]}@${running}`);
      notes.push(`the keyset names engine ${running}, not the compose's: both are checked`);
    }
    const seen = state?.get(composeHash);
    const seenAll = Boolean(seen) && refs.every((r) => (seen.images ?? []).includes(r));
    const releaseName = result.release?.name ?? '(unnamed)';
    if (images || !seenAll) {
      result.images_forced = !images;
      const hints = report.attestation.source_provenance?.image_provenance?.images ?? [];
      for (const ref of refs) {
        const digest = ref.split('@')[1];
        const hint = hints.find((h) => h.digest === digest) ?? {};
        const buildArgs = { ...(hint.build_args ?? {}) };
        if (nameOf(ref) === 'trishool-training' && engineRef && buildArgs.ENGINE_IMAGE === undefined) buildArgs.ENGINE_IMAGE = engineRef;
        const given = commit ?? hint.repo_commit ?? undefined;
        log(`image: ${ref}`);
        const checked = await checkImage({
          ref, buildArgs, dockerfile: hint.dockerfile ?? undefined, commit: given,
          commitSource: commit ? 'given (--commit)' : hint.repo_commit ? 'the platform build record' : undefined,
          ...imageOptions, log,
        });
        result.images.push(checked);
        lines.push({
          id: `image:${nameOf(ref)}`, title: `${nameOf(ref)} ${digest.slice(0, 19)}… is its Dockerfile at the commit`, status: checked.status,
          detail: imageDetail(checked), by: 'trishool-verify',
        });
      }
      const allPass = result.images.length > 0 && result.images.every((i) => i.status === 'pass');
      if (!seen) result.new_release = { compose_hash: composeHash, name: result.release?.name ?? null, images: allPass ? 'pass' : 'fail', forced: !images };
      else if (!images) notes.push(`images: forced for ${releaseName} (${composeHash.slice(0, 8)}): an image the state file has not seen pass`);
      if (allPass && state) {
        state.record(composeHash, { name: result.release?.name ?? null, images: [...new Set([...(seen?.images ?? []), ...refs])], passed_at: new Date().toISOString(), gateway: base });
        result.state_recorded = true;
      }
    } else {
      result.images_forced = false;
      notes.push(`images: not re-run (--no-images): ${releaseName} (${composeHash.slice(0, 8)}) was rebuilt from source on this machine at ${seen.passed_at} (${state.path})`);
    }
  } else if (images || phalaOk) {
    lines.push({ id: 'images', title: 'images against the repo', status: 'fail', detail: !phalaOk ? 'not checked: Hardware, Fresh and Code (id-1..id-4) did not all pass' : 'the report has no app_compose', by: 'trishool-verify' });
  }
  return finish();

  function finish() {
    lines.splice(0, lines.length, ...named(lines)); // plain names, in the website's order
    const counted = lines.filter((l) => l.status !== 'skip' && l.status !== 'n/a');
    result.verified = counted.length > 0 && counted.every((l) => l.status === 'pass') && phalaRan();
    return result;
  }
  function phalaRan() {
    return PHALA_REQUIRED.every((id) => lines.some((l) => l.id === id));
  }
}

export function imageDetail(checked) {
  const sum = (k) => (checked.layers ?? []).reduce((n, l) => n + l.counts[k], 0);
  const commitText = checked.commit ? `commit ${checked.commit.slice(0, 12)} (${checked.commit_source ?? 'given'})` : 'no commit';
  if (checked.status !== 'pass') return `${commitText}; ${checked.problems.length} problem(s): ${checked.problems.slice(0, 3).join('; ')}`;
  return `${commitText}; base ${checked.base?.layers ?? 0} layers = ${checked.base?.ref?.split("@")[0] ?? "?"}; ${sum('same')} files byte-equal to the repo, ${sum('explained')} explained, 0 unexplained`;
}
