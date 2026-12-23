// The pre-launch script against its published proof: the shared vectors (the platform's guard,
// copied unchanged from its shared/vectors/pre_launch_v1.json), then a proof naming another script.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { preLaunchRefusal, readPreLaunch, reviewedScript } from '../src/compose.mjs';

const vectors = JSON.parse(readFileSync(new URL('./fixtures/pre_launch_v1.json', import.meta.url), 'utf8'));

for (const vector of vectors.cases) {
  test(`pre-launch vector: ${vector.title}`, () => {
    const script = JSON.parse(vector.app_compose).pre_launch_script;
    const shown = { status: vector.expect.status, sha256: vector.expect.sha256 };

    assert.equal(reviewedScript(script, shown), vector.expect.code_passes);
  });
}

test('a proof that shows another reviewed script does not cover this one', () => {
  const [reviewed, other] = ['reviewed script', 'script not on the reviewed list'].map((title) => vectors.cases.find((c) => c.title === title));
  const script = JSON.parse(other.app_compose).pre_launch_script;

  assert.equal(reviewedScript(script, { status: 'allowed', sha256: reviewed.expect.sha256 }), false);
});

// A published proof, judged as enforced admission judges it (the platform's published_refusal), with and without the
// box's measured app-compose.
for (const vector of vectors.proofs) {
  test(`pre-launch published proof: ${vector.title}`, () => {
    const reason = preLaunchRefusal(vector.pre_launch, vector.app_compose ?? undefined);

    assert.equal(reason, vector.expect.reason);
    assert.equal(reason === null, vector.expect.code_passes);
  });
}

test('the public rule is the enforced one: each stored status gets its enforced refusal', () => {
  assert.equal(vectors.public_rule, 'enforce');
  for (const { status, refusal_when_enforced } of vectors.statuses) {
    assert.equal(preLaunchRefusal({ status, sha256: null }), refusal_when_enforced);
  }
});

test('the script is read and hashed as the guard reads it', () => {
  for (const vector of vectors.cases) assert.equal(readPreLaunch(vector.app_compose).sha256, vector.expect.sha256);
  assert.equal(readPreLaunch('not json'), undefined);
});
