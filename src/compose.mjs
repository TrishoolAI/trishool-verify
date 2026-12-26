// Whether a box's compose is a published release's, as Trishool's admission decides it (content
// decides): a measured app-compose.json (its sha256 is the compose hash measured into RTMR3) that
// differs from a published release's only in the fields that release's rules leave free. The same
// answers as the platform: test/fixtures/compose_match_v1.json. Fail closed: a published rule wider
// than admission ever allows is cut back, and a release whose text is not its hash is never used.

import { createHash } from 'node:crypto';

const MINER_KEY = 'TRISHOOL_MINER_KEY';
// The widest rules admission has: a published rule outside these is ignored (the field must match).
const FREE_TYPES = {
  name: 'string', salt: 'string', storage_fs: 'string', swap_size: 'bigint', storage_discard: 'boolean',
  features: 'array', default_gateway_domain: 'string', gateway_enabled: 'boolean', tproxy_enabled: 'boolean',
  public_sysinfo: 'boolean', public_tcbinfo: 'boolean',
};
const EXTRA_ENVS = new Set(['DSTACK_DOCKER_REGISTRY', 'DSTACK_DOCKER_USERNAME', 'DSTACK_DOCKER_PASSWORD']);
// Judged by another check: the pre-launch script, and the host's KMS key (26 Dec), which the
// custody check judges against the KMS lists; here it must only be text.
const CHECKED_APART = new Set(['pre_launch_script', 'key_provider_id']);
const TEXT_FIELDS = new Set(['docker_compose_file']);

export const sha256Hex = (text) => createHash('sha256').update(text, 'utf8').digest('hex');
const hex = (value) => String(value ?? '').toLowerCase().replace(/^0x/, '');

/** A release's published rules, cut to what admission ever allows. */
export function rulesOf(published) {
  const list = (value) => (Array.isArray(value) ? value : []);
  return {
    free: new Set(list(published?.free_fields).filter((field) => Object.hasOwn(FREE_TYPES, field))),
    extra: new Set(list(published?.extra_envs).filter((name) => EXTRA_ENVS.has(name))),
    apart: new Set(list(published?.checked_apart).filter((field) => CHECKED_APART.has(field))),
    // Reviewed host-written init scripts (sha256): a box's may differ from the release's when every
    // script in both is on the list; empty: they must be equal (platform phala_init_script).
    scripts: new Set(list(published?.init_scripts).map(hex).filter((value) => /^[0-9a-f]{64}$/.test(value))),
  };
}

// The init scripts an app-compose holds: a list, one text, or none (absent, null, "" or []).
function scriptsOf(compose) {
  const raw = compose.init_script;
  if (raw === undefined || raw === null || raw === '' || (Array.isArray(raw) && raw.length === 0)) return [];
  return Array.isArray(raw) ? raw : [raw];
}

const unreviewed = (compose, reviewed) => scriptsOf(compose).some((script) => typeof script !== 'string' || !reviewed.has(sha256Hex(script)));

class NotJson extends Error {}

/** JSON as Python's json.loads reads it, refusing a repeated key: integers as BigInt (so 1 and 1.0
 * differ, as there), other numbers as Number. Throws NotJson for anything else. */
export function parseJson(text) {
  let at = 0;
  const fail = () => { throw new NotJson(); };
  const space = () => { while (at < text.length && ' \t\n\r'.includes(text[at])) at += 1; };
  const word = (literal) => {
    if (!text.startsWith(literal, at)) return false;
    at += literal.length;
    return true;
  };
  const string = () => {
    const start = at;
    at += 1;
    while (at < text.length && text[at] !== '"') {
      if (text.charCodeAt(at) < 0x20) fail();
      at += text[at] === '\\' ? 2 : 1;
    }
    if (at >= text.length) fail();
    at += 1;
    try {
      return JSON.parse(text.slice(start, at));
    } catch {
      // A bad escape: not JSON (fail closed).
      return fail();
    }
  };
  const value = () => {
    space();
    if (word('{')) {
      const found = {};
      space();
      if (word('}')) return found;
      for (;;) {
        space();
        if (text[at] !== '"') fail();
        const key = string();
        if (Object.hasOwn(found, key)) fail();
        space();
        if (!word(':')) fail();
        found[key] = value();
        space();
        if (word('}')) return found;
        if (!word(',')) fail();
      }
    }
    if (word('[')) {
      const found = [];
      space();
      if (word(']')) return found;
      for (;;) {
        found.push(value());
        space();
        if (word(']')) return found;
        if (!word(',')) fail();
      }
    }
    if (text[at] === '"') return string();
    if (word('true')) return true;
    if (word('false')) return false;
    if (word('null')) return null;
    if (word('NaN')) return NaN;
    if (word('Infinity')) return Infinity;
    if (word('-Infinity')) return -Infinity;
    const number = /^-?(0|[1-9]\d*)(\.\d+)?([eE][+-]?\d+)?/.exec(text.slice(at));
    if (!number) fail();
    at += number[0].length;
    return number[2] || number[3] ? Number(number[0]) : BigInt(number[0]);
  };
  const found = value();
  space();
  if (at !== text.length) fail();
  return found;
}

const kindOf = (value) => (value === null ? 'null' : Array.isArray(value) ? 'array' : typeof value);

/** Python's ==: numbers and booleans by value (True == 1 == 1.0), containers item by item. */
function same(a, b) {
  const numeric = (value) => ['bigint', 'number', 'boolean'].includes(typeof value);
  if (numeric(a) && numeric(b)) {
    const [x, y] = [a, b].map((value) => (typeof value === 'boolean' ? Number(value) : value));
    return typeof x === 'bigint' && typeof y === 'bigint' ? x === y : Number(x) === Number(y);
  }
  const kind = kindOf(a);
  if (kind !== kindOf(b)) return false;
  if (kind === 'array') return a.length === b.length && a.every((item, i) => same(item, b[i]));
  if (kind === 'object') {
    const keys = Object.keys(a);
    return keys.length === Object.keys(b).length && keys.every((key) => Object.hasOwn(b, key) && same(a[key], b[key]));
  }
  return a === b;
}

function envsAllowed(found, reference, extra) {
  if (!Array.isArray(found) || !found.every((name) => typeof name === 'string')) return false;
  if (new Set(found).size !== found.length || !found.includes(MINER_KEY)) return false;
  const allowed = new Set([...(Array.isArray(reference) ? reference : []), ...extra]);
  return found.every((name) => allowed.has(name));
}

/** The first field (sorted) where the box's compose may not differ from the release's, or null. */
export function difference(box, reference, rules) {
  const fields = [...new Set([...Object.keys(box), ...Object.keys(reference)])].sort();
  for (const field of fields) {
    if (field === 'key_provider_id' && rules.apart.has(field)) {
      if (Object.hasOwn(box, field) && kindOf(box[field]) !== 'string') return field;
      continue;
    }
    if (rules.apart.has(field)) continue;
    if (field === 'init_script' && rules.scripts.size > 0) {
      if (unreviewed(box, rules.scripts)) return 'init_script_unknown';
      const equal = Object.hasOwn(box, field) && Object.hasOwn(reference, field) && kindOf(box[field]) === kindOf(reference[field]) && same(box[field], reference[field]);
      if (!equal && unreviewed(reference, rules.scripts)) return field;
      continue;
    }
    if (rules.free.has(field)) {
      if (Object.hasOwn(box, field) && kindOf(box[field]) !== FREE_TYPES[field]) return field;
    } else if (field === 'allowed_envs') {
      if (!envsAllowed(box[field], reference[field], rules.extra)) return field;
    } else {
      if (!Object.hasOwn(box, field) || !Object.hasOwn(reference, field)) return field;
      let [found, wanted] = [box[field], reference[field]];
      if (TEXT_FIELDS.has(field) && typeof found === 'string' && typeof wanted === 'string') [found, wanted] = [found.replace(/\n$/, ''), wanted.replace(/\n$/, '')];
      if (kindOf(found) !== kindOf(wanted) || !same(found, wanted)) return field;
    }
  }
  return null;
}

function object(text) {
  try {
    const found = parseJson(text);
    return kindOf(found) === 'object' ? found : null;
  } catch (error) {
    if (error instanceof NotJson) return null;
    throw error;
  }
}

/**
 * The admission check's answer for a box compose against these releases ({app_compose,
 * compose_hash, rules}): the release matched, or why not (`not_measured`, `not_app_compose`,
 * `no_recipe`, or the first differing field of the first release).
 */
export function matchCompose(text, measuredHash, targets) {
  if (typeof text !== 'string' || !measuredHash || sha256Hex(text) !== hex(measuredHash)) return { target: null, reason: 'not_measured' };
  const box = object(text);
  if (!box) return { target: null, reason: 'not_app_compose' };
  const reasons = [];
  for (const target of targets) {
    const reference = typeof target.app_compose === 'string' && sha256Hex(target.app_compose) === hex(target.compose_hash) ? object(target.app_compose) : null;
    if (!reference) continue;
    const reason = difference(box, reference, rulesOf(target.rules));
    if (reason === null) return { target, reason: null };
    reasons.push(reason);
  }
  return { target: null, reason: reasons[0] ?? 'no_recipe' };
}

const current = (r) => r.approved === true && r.state !== 'retired' && !r.retired_at;

/** The published releases a box's compose may be matched against: approved, current, with text and rules. */
export function matchTargets(references) {
  return (references ?? [])
    .filter((r) => current(r) && typeof r.app_compose === 'string' && r.compose_hash && r.compose_rules)
    .map((r) => ({ ...r, rules: r.compose_rules }));
}

/** Fields the matched release's rules leave to another check, where the box's compose differs. */
export function apartDifferences(text, target) {
  const [box, reference] = [object(text), object(target.app_compose)];
  if (!box || !reference) return [];
  return [...rulesOf(target.rules).apart].filter((field) => !same(box[field] ?? null, reference[field] ?? null) || kindOf(box[field] ?? null) !== kindOf(reference[field] ?? null));
}

// The pre-launch guard's statuses (platform admission/pre_launch.py) and its two refusal codes.
const PRE_LAUNCH_STATUSES = new Set(['none', 'allowed', 'flagged', 'unknown']);
export const PRE_LAUNCH_NOT_ALLOWED = 'pre_launch_not_allowed';
export const PRE_LAUNCH_UNKNOWN = 'pre_launch_unknown';

// Python's json.dumps (default separators, ASCII only): how the guard hashes a script that is not text.
function pyDumps(value) {
  if (value === null) return 'null';
  if (Array.isArray(value)) return `[${value.map(pyDumps).join(', ')}]`;
  if (typeof value === 'object') return `{${Object.entries(value).map(([k, v]) => `${pyDumps(k)}: ${pyDumps(v)}`).join(', ')}}`;
  if (typeof value === 'string') return JSON.stringify(value).replace(/[\u007f-\uffff]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`);
  return JSON.stringify(value);
}

/** The script in a measured app-compose, as the guard reads it: {sha256, length}; sha256 null for no script (absent,
 * null or empty); undefined when the text is not one JSON object. */
export function readPreLaunch(appCompose) {
  let compose;
  try {
    compose = JSON.parse(appCompose);
  } catch {
    return undefined;
  }
  if (!compose || typeof compose !== 'object' || Array.isArray(compose)) return undefined;
  const script = compose.pre_launch_script;
  if (script === undefined || script === null || script === '') return { sha256: null, length: 0 };
  const data = Buffer.from(typeof script === 'string' ? script : pyDumps(script), 'utf8');
  return { sha256: createHash('sha256').update(data).digest('hex'), length: data.length };
}

/**
 * What a published proof's pre-launch script means for the Code row, as enforced admission judges the status the
 * proof stored (production's `auto` enforces; shared vectors pre_launch_v1.json, `proofs`): null when it passes,
 * else the refusal code. Only `none` or `allowed` passes; `flagged` is not allowed; `unknown`, no status, or one not
 * known reads as unknown. With the box's measured app-compose, its script must be the one the status names.
 */
export function preLaunchRefusal(published, appCompose) {
  const shown = published && typeof published === 'object' ? published : {};
  const status = PRE_LAUNCH_STATUSES.has(shown.status) ? shown.status : 'unknown';
  if (status === 'flagged') return PRE_LAUNCH_NOT_ALLOWED;
  if (status === 'unknown') return PRE_LAUNCH_UNKNOWN;
  if (appCompose === undefined || appCompose === null) return null;
  const found = readPreLaunch(appCompose);
  if (!found) return PRE_LAUNCH_UNKNOWN;
  const named = typeof shown.sha256 === 'string' ? shown.sha256.trim().toLowerCase().replace(/^0x/, '') : null;
  const expected = status === 'allowed' ? named : null;
  if (found.sha256 !== expected || (status === 'allowed' && !expected)) return PRE_LAUNCH_NOT_ALLOWED;
  return null;
}

/** Plain words for a refusal code, for a line's detail. */
export function preLaunchWords(code, published) {
  const status = published?.status ?? 'nothing';
  if (code === PRE_LAUNCH_UNKNOWN) return `the box's published proof does not show which pre-launch script ran (it says ${status}); enforced admission refuses that`;
  return `the box's pre-launch script is not one Trishool reviewed (its published proof says ${status}); enforced admission refuses it`;
}

/**
 * Whether a box's pre-launch script is one its published proof shows as reviewed: `allowed` with
 * that script's sha256, or `none` for no script (absent, null or empty). preLaunchRefusal on a compose
 * holding just that script.
 */
export function reviewedScript(script, shown) {
  return preLaunchRefusal(shown, JSON.stringify({ pre_launch_script: script ?? null })) === null;
}

export const PRE_LAUNCH_LINE = 'pre-launch';
const PRE_LAUNCH_TITLE = "the box's pre-launch script is none or one Trishool reviewed (as enforced admission judges its published proof)";

/** The box's published pre-launch status: its entry on the public list (serving, else last proven), or null. */
export function publishedPreLaunch(publicList, serverId) {
  const listed = [...(publicList?.boxes ?? []), ...(publicList?.last_proven ?? [])].find((b) => serverId && b.box_id === serverId);
  return listed?.attestation?.pre_launch ?? null;
}

/**
 * One line for the pre-launch script: the published status judged as enforced, against the measured app-compose.
 * `record` is the attestation's own platform record when the caller has it (a receipt's); else the public list's
 * entry for the box.
 */
export function checkPreLaunch({ publicList, serverId, appCompose, listError, record }) {
  const line = (status, detail, evidence = {}) => ({ id: PRE_LAUNCH_LINE, title: PRE_LAUNCH_TITLE, status, detail, evidence });
  const fromRecord = record && typeof record === 'object' && 'pre_launch' in record;
  if (listError && !fromRecord) return line('fail', `could not read Trishool's list (${listError}): the published pre-launch status is unknown`);
  const shown = fromRecord ? record.pre_launch : publishedPreLaunch(publicList, serverId);
  const code = preLaunchRefusal(shown, typeof appCompose === 'string' ? appCompose : undefined);
  const evidence = { published: shown, refusal: code };
  if (code) return line('fail', preLaunchWords(code, shown), evidence);
  return line('pass', shown.status === 'none'
    ? 'no pre-launch script: the measured compose has none, as the published proof says'
    : `reviewed script ${String(shown.sha256).slice(0, 8)}…: the measured compose's script is the one the published proof shows as reviewed`, evidence);
}
