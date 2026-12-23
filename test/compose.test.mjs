// The compose match, case by case: the shared vectors (the platform's admission answers, copied
// unchanged from its shared/vectors/compose_match_v1.json), then the fail-closed limits.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { matchCompose, matchTargets, sha256Hex } from '../src/compose.mjs';

const vectors = JSON.parse(readFileSync(new URL('./fixtures/compose_match_v1.json', import.meta.url), 'utf8'));
const target = (rules) => ({ ...vectors.reference, rules });

for (const vector of vectors.cases) {
  test(`shared vector: ${vector.title}`, () => {
    const found = matchCompose(vector.app_compose, vector.measured_compose_hash, [target(vectors.rules[vector.rules])]);

    assert.deepEqual({ pass: found.target !== null, reason: found.reason }, vector.expect);
  });
}

test('a published rule wider than admission ever allows is ignored', () => {
  const box = JSON.stringify({ ...JSON.parse(vectors.reference.app_compose), docker_compose_file: 'services: {}\n' });
  const wide = { free_fields: ['docker_compose_file'], extra_envs: ['LD_PRELOAD'], checked_apart: ['allowed_envs'] };

  assert.equal(matchCompose(box, sha256Hex(box), [target(wide)]).reason, 'docker_compose_file');
});

test('a release whose published text is not its hash is never matched', () => {
  const text = vectors.reference.app_compose;
  const forged = { app_compose: text.replace('example-release', 'other'), compose_hash: vectors.reference.compose_hash, rules: vectors.rules.strict };

  assert.deepEqual(matchCompose(text, sha256Hex(text), [forged]), { target: null, reason: 'no_recipe' });
});

test('only current, approved releases with text and rules are matched against', () => {
  const base = { ...vectors.reference, approved: true, state: 'upcoming', retired_at: null, compose_rules: vectors.rules.strict };
  const references = [base, { ...base, state: 'retired', retired_at: '2026-12-23T00:00:00Z' }, { ...base, approved: false }, { ...base, compose_rules: null }, { ...base, app_compose: null }];

  assert.equal(matchTargets(references).length, 1);
  assert.deepEqual(matchTargets(references)[0].rules, vectors.rules.strict);
});

test('a reviewed init script list is read as sha256 hex only; anything else is dropped', () => {
  const reference = JSON.parse(vectors.reference.app_compose);
  const other = '#!/bin/sh\necho added\n';
  const box = JSON.stringify({ ...reference, init_script: [other] });
  const rules = { ...vectors.rules.wide, init_scripts: [...vectors.rules.wide.init_scripts, 'not-a-hash', sha256Hex(other).toUpperCase()] };

  assert.equal(matchCompose(box, sha256Hex(box), [target(rules)]).reason, null);
  assert.equal(matchCompose(box, sha256Hex(box), [target({ ...rules, init_scripts: ['not-a-hash'] })]).reason, 'init_script');
});
