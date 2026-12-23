// The release check: the box runs a release Trishool publishes, in full. No pinning: the tool
// follows the platform's public list (GET <gateway>/v1/public/attestations, `references[]`), and
// checks it rather than trusting it:
//   1. the compose hash measured into RTMR3 is on the list (a `retired` entry is not: a backstop);
//   2. the entry publishes app_compose, and sha256(app_compose) is that compose hash;
//   3. the OS measurements in the verified quote (MRTD, RTMR0..2) equal the entry's.
// A compose not listed itself passes when its measured text matches a published release's as
// admission matches it (compose.mjs), checked against that release the same way.
// The images that compose pins are checked against their source apart (image:* lines, and the
// first-seen rule in verify.mjs). --accept-compose narrows the list further, as before.

import { createHash } from 'node:crypto';

export const LINE_ID = 'release';
const TITLE = "the box's release is on Trishool's published list, in full (compose text, OS measurements)";
export const OS_FIELDS = ['mrtd', 'rtmr0', 'rtmr1', 'rtmr2'];
// TDX v4 quote: a 48-byte header, then the TD report body. MRTD follows TEE_TCB_SVN (16), MRSEAM
// (48), MRSIGNERSEAM (48), SEAM/TD attributes and XFAM (8 each); then MRCONFIGID, MROWNER,
// MROWNERCONFIG and RTMR0..3, 48 bytes each (RTMR3 at 520, as @phala/aci-verifier reads it).
const OFFSETS = { mrtd: 184, rtmr0: 376, rtmr1: 424, rtmr2: 472 };

const hex = (v) => String(v ?? '').toLowerCase().replace(/^0x/, '');
const h8 = (v) => hex(v).slice(0, 8);
const isRetired = (r) => r.state === 'retired' || Boolean(r.retired_at);

/** MRTD and RTMR0..2 from a raw TDX v4 quote (hex). Undefined fields if the quote is too short. */
export function osOfQuote(quoteHex) {
  const bytes = Buffer.from(hex(quoteHex), 'hex');
  const out = {};
  for (const [name, at] of Object.entries(OFFSETS)) if (bytes.length >= at + 48) out[name] = bytes.subarray(at, at + 48).toString('hex');
  return out;
}

/** The compose hashes a box may run: on the list, not retired; narrowed by --accept-compose if given. */
export function followedHashes(references, given = []) {
  const listed = [...new Set((references ?? []).filter((r) => typeof r.compose_hash === 'string' && !isRetired(r)).map((r) => hex(r.compose_hash)))];
  return given.length ? listed.filter((h) => given.includes(h)) : listed;
}

/**
 * One line for the box's release. Options: composeHash (measured, from id-4; undefined when the
 * measurement did not verify), quote (raw hex), references (the list, or undefined if unreadable),
 * listError, listUrl, given (--accept-compose hashes).
 */
export function checkRelease({ composeHash, quote, references, listError, listUrl, given = [], content = null }) {
  const line = (status, detail, evidence = {}) => ({ id: LINE_ID, title: TITLE, status, detail, evidence });
  if (references === undefined) return line('fail', `could not read Trishool's list ${listUrl} (${listError ?? 'no answer'}): a release cannot be checked without it`);
  if (!composeHash) return line('fail', 'not checked: the compose measured into RTMR3 did not verify (id-4)');
  const hash = hex(composeHash);
  const entries = references.filter((r) => hex(r.compose_hash) === hash);
  const current = entries.filter((r) => !isRetired(r));
  // Not listed itself, but the box's measured compose matches a published release's as admission
  // matches it (compose.mjs): checked against that release, and read the same as an exact pass.
  if (current.length === 0 && content && hex(content.hash) === hash) return contentRelease({ hash, quote, content, line });
  if (entries.length === 0) return line('fail', `compose ${h8(hash)} is not on Trishool's list (${listUrl})`, { compose_hash: hash });
  if (current.length === 0) {
    const r = entries[0];
    return line('fail', `release ${r.name ?? '(unnamed)'} (${h8(hash)}) is not on Trishool's list: taken off ${r.retired_at ?? '(date not given)'}`, { compose_hash: hash, name: r.name ?? null, state: r.state });
  }
  const named = current[0];
  const evidence = { compose_hash: hash, name: named.name ?? null, state: named.state ?? null, compose_match: named.compose_match ?? null, compose_reference: named.compose_reference ?? null };
  if (given.length && !given.includes(hash)) return line('fail', `release ${named.name ?? '(unnamed)'} (${h8(hash)}) is published, but not in your --accept-compose list`, evidence);
  const withText = current.filter((r) => typeof r.app_compose === 'string' && r.app_compose.length > 0);
  if (withText.length === 0) return line('fail', `release not published in full: Trishool's list has no app_compose for ${h8(hash)}`, evidence);
  const textOk = withText.filter((r) => createHash('sha256').update(r.app_compose).digest('hex') === hash);
  if (textOk.length === 0) {
    const got = createHash('sha256').update(withText[0].app_compose).digest('hex');
    return line('fail', `release not published in full: the published app_compose hashes to ${h8(got)}…, not the measured ${h8(hash)}…`, evidence);
  }
  const measured = osOfQuote(quote);
  evidence.os = measured;
  if (OS_FIELDS.some((f) => !measured[f])) return line('fail', 'not checked: the quote is too short to read MRTD and RTMR0..2', evidence);
  const full = textOk.filter((r) => OS_FIELDS.every((f) => typeof r[f] === 'string' && r[f]));
  if (full.length === 0) return line('fail', `release not published in full: Trishool's list has no OS measurements (MRTD, RTMR0..2) for ${h8(hash)}`, evidence);
  const match = full.find((r) => OS_FIELDS.every((f) => hex(r[f]) === measured[f]));
  if (!match) return line('fail', osDiffers(full[0], measured), evidence);
  return passLine(line, hash, match, { ...evidence, compose_match: match.compose_match ?? null, compose_reference: match.compose_reference ?? null });
}

function osDiffers(r, measured) {
  const differ = OS_FIELDS.filter((f) => hex(r[f]) !== measured[f]).map((f) => `${f.toUpperCase()} box ${measured[f].slice(0, 12)}… ≠ published ${hex(r[f]).slice(0, 12)}…`);
  return `OS differs from the published release: ${differ.join('; ')}`;
}

// An exact and a content match read the same; how it matched stays in the evidence, for --json.
function passLine(line, hash, match, evidence) {
  return line('pass', `${match.name ?? '(unnamed)'} (${h8(hash)}, ${match.state}): the measured compose is a published release's; MRTD and RTMR0..2 equal the published values`,
    { ...evidence, name: match.name ?? null, state: match.state ?? null });
}

/** The release line for a compose matched by content: `content` is {hash, target, problem}. */
function contentRelease({ hash, quote, content, line }) {
  const { target } = content;
  const evidence = { compose_hash: hash, name: target.name ?? null, state: target.state ?? null, compose_match: 'recipe', compose_reference: `${target.name ?? '(unnamed)'} (${hex(target.compose_hash)})` };
  if (content.problem) return line('fail', content.problem, evidence);
  const measured = osOfQuote(quote);
  evidence.os = measured;
  if (OS_FIELDS.some((f) => !measured[f])) return line('fail', 'not checked: the quote is too short to read MRTD and RTMR0..2', evidence);
  if (!OS_FIELDS.every((f) => typeof target[f] === 'string' && target[f])) return line('fail', `release not published in full: Trishool's list has no OS measurements (MRTD, RTMR0..2) for ${h8(hash)}`, evidence);
  if (!OS_FIELDS.every((f) => hex(target[f]) === measured[f])) return line('fail', osDiffers(target, measured), evidence);
  return passLine(line, hash, target, evidence);
}
