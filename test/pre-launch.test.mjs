// The pre-launch script against its published proof: the shared vectors (the platform's guard,
// copied unchanged from its shared/vectors/pre_launch_v1.json), then a proof naming another script.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { reviewedScript } from '../src/compose.mjs';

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
