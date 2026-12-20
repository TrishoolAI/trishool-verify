// Which vLLM source a patched file is checked against. The GPU base names its commit in a label;
// vLLM's CPU image names none, so the version our own build step requires (check_vllm_flags.py
// --vllm-version) names the release tag. Either way the file comparison is the proof. "No" first.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { vllmRevision } from '../src/image/rules.mjs';

const run = (command) => ({ op: 'RUN', command });
const ctx = (labels, instructions) => ({ base: { config: { config: { Labels: labels } } }, stage: { instructions } });

test('no label and no version our build requires: no revision', () => {
  assert.equal(vllmRevision(ctx({}, [run('python3 /tmp/patch_hidden_states_cpu.py')])), undefined);
});

test('a version that is not a plain release number is not turned into a tag', () => {
  assert.equal(vllmRevision(ctx({}, [run('python3 /tmp/check_vllm_flags.py --vllm-version main;rm -rf /')])), undefined);
});

test('the base image\'s revision label wins', () => {
  const got = vllmRevision(ctx({ 'org.opencontainers.image.revision': 'abc123' }, [run('python3 /tmp/check_vllm_flags.py --vllm-version 0.35.0')]));

  assert.deepEqual(got, { revision: 'abc123', from: 'the base image\'s revision label' });
});

test('no label: the vLLM version our build step requires names the release tag', () => {
  const got = vllmRevision(ctx({ 'org.opencontainers.image.version': '22.04' }, [run('python3 /tmp/check_vllm_flags.py --vllm-version 0.35.0 --log-rules /tmp/x.py')]));

  assert.deepEqual(got, { revision: 'v0.35.0', from: 'the vLLM version the build\'s own check requires (check_vllm_flags.py --vllm-version)' });
});
