// Engine builds with GLM_LOOP_PATCH and ENGINE_PROFILE: two steps the checker had no rule for. (1) GLM_LOOP_PATCH=1 runs image/patch_glm_loop_nvfp4.py, which edits vLLM's
// glm_loop model file in place and deletes its stale bytecode: the file must be the base image's
// own file with that script applied. (2) ENGINE_PROFILE copies image/profiles/<name>.json to
// /opt/trishool/engine_profile.json with cp: the file must be the one the earlier COPY brought.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { checkImage } from '../src/image/check.mjs';
import { cpPairs } from '../src/image/rules.mjs';
import { createRegistry } from '../src/image/registry.mjs';
import { fakeRegistry } from './support/fake-registry.mjs';
import { fakeSource } from './support/fake-source.mjs';
import { tarLayer } from './support/tar-builder.mjs';

const SITE = 'usr/local/lib/python3.14/dist-packages';
const MODEL = `${SITE}/vllm/models/glm_loop/nvidia/model.py`;
const MODEL_PYC = `${SITE}/vllm/models/glm_loop/nvidia/__pycache__/model.cpython-314.pyc`;
const ORIGINAL = 'class GlmLoopModel:\n    def __init__(self):\n        layout = 1\n';
// Same mechanics as the real script: finds the file by import, edits it, drops its bytecode.
const PATCH = `import importlib.util, pathlib, sys
spec = importlib.util.find_spec("vllm.models.glm_loop.nvidia.model")
path = pathlib.Path(spec.origin)
src = path.read_text()
if "# [patch]" in src:
    sys.exit(0)
path.write_text(src.replace("        layout = 1\\n", "        layout = 1\\n        # [patch] slots\\n"))
for pyc in path.parent.glob("__pycache__/model.*.pyc"):
    pyc.unlink()
print("patched:", path)
`;
const PATCHED = ORIGINAL.replace('        layout = 1\n', '        layout = 1\n        # [patch] slots\n');
const PROFILE = '{"name": "example-tp4"}\n';

const PATCH_RUN = `if [ "$GLM_LOOP_PATCH" = "1" ]; then python3 -B /tmp/patch_glm_loop_nvfp4.py | grep -q '^patched:'; fi`;
const PROFILE_RUN = `if [ -n "$ENGINE_PROFILE" ]; then cp "/tmp/profiles/$ENGINE_PROFILE.json" /opt/trishool/engine_profile.json; fi; rm -rf /tmp/profiles`;
const DOCKERFILE = (base) => `ARG BASE=${base}
FROM \${BASE}
ARG ENGINE_PROFILE=
ARG GLM_LOOP_PATCH=0
RUN --mount=type=bind,source=image/patch_glm_loop_nvfp4.py,target=/tmp/patch_glm_loop_nvfp4.py \\
    ${PATCH_RUN}
COPY image/profiles/ /tmp/profiles/
RUN ${PROFILE_RUN}
`;

function world({ model = PATCHED, profile = PROFILE, baseModel = ORIGINAL, extraPatchLayer = [] } = {}) {
  const reg = fakeRegistry();
  const baseLayer = tarLayer([
    { path: 'usr/' }, { path: 'usr/bin/python3', data: 'py' }, { path: 'opt/' }, { path: 'opt/trishool/' },
    ...(baseModel === null ? [] : [{ path: MODEL, data: baseModel }, { path: MODEL_PYC, data: 'old bytecode' }]),
  ]);
  const base = reg.push('lib/base', { layers: [baseLayer], history: [{ created_by: 'ADD rootfs /' }], config: { Env: ['PATH=/usr/bin'] } });
  const image = reg.push('org/engine', {
    layers: [
      baseLayer,
      tarLayer([{ path: MODEL, data: model }, { path: `${SITE}/vllm/models/glm_loop/nvidia/__pycache__/.wh.model.cpython-314.pyc` }, ...extraPatchLayer]),
      tarLayer([{ path: 'tmp/' }, { path: 'tmp/profiles/' }, { path: 'tmp/profiles/example-tp4.json', data: PROFILE }]),
      tarLayer([{ path: 'opt/trishool/engine_profile.json', data: profile }, { path: 'tmp/.wh.profiles' }]),
    ],
    history: [
      { created_by: 'ADD rootfs /' },
      { created_by: 'ARG ENGINE_PROFILE=', empty_layer: true },
      { created_by: 'ARG GLM_LOOP_PATCH=0', empty_layer: true },
      { created_by: `RUN |2 ENGINE_PROFILE=example-tp4 GLM_LOOP_PATCH=1 /bin/sh -c ${PATCH_RUN} # buildkit` },
      { created_by: 'COPY image/profiles/ /tmp/profiles/ # buildkit' },
      { created_by: `RUN |2 ENGINE_PROFILE=example-tp4 GLM_LOOP_PATCH=1 /bin/sh -c ${PROFILE_RUN} # buildkit` },
    ],
    config: { Env: ['PATH=/usr/bin'] },
  });
  const source = fakeSource({
    'image/engine.Dockerfile': DOCKERFILE(base.ref),
    'image/patch_glm_loop_nvfp4.py': PATCH,
    'image/profiles/example-tp4.json': PROFILE,
  });
  return { reg, image, source };
}

const run = (w) => checkImage({
  ref: w.image.ref, commit: w.source.commit, dockerfile: 'image/engine.Dockerfile',
  buildArgs: { ENGINE_PROFILE: 'example-tp4', GLM_LOOP_PATCH: '1' },
  registry: createRegistry({ fetch: w.reg.fetch }), source: w.source,
});
const findings = (result) => result.layers.flatMap((l) => l.findings);

test('an engine build with the glm_loop patch and a profile passes: the patched model file is the base\'s with the script applied, the profile is the one copied', async () => {
  const result = await run(world());

  assert.equal(result.status, 'pass', JSON.stringify([result.problems, findings(result)]));
});

test('a model file that is not the base\'s file with the patch applied differs, named', async () => {
  const result = await run(world({ model: `${PATCHED}import os  # extra\n` }));

  assert.equal(result.status, 'fail');
  assert.ok(findings(result).some((f) => f.path === MODEL && f.verdict === 'differs'), JSON.stringify(findings(result)));
});

test('with no original in the base image, the patched model file is unexplained and says why', async () => {
  const result = await run(world({ baseModel: null }));

  assert.equal(result.status, 'fail');
  assert.match(findings(result).find((f) => f.path === MODEL)?.why ?? '', /not in the base image/);
});

test('a profile whose bytes are not the copied file\'s differs', async () => {
  const result = await run(world({ profile: '{"name": "something-else"}\n' }));

  assert.equal(result.status, 'fail');
  assert.ok(findings(result).some((f) => f.path === 'opt/trishool/engine_profile.json' && f.verdict === 'differs'), JSON.stringify(findings(result)));
});

test('the patch step explains only its own file\'s bytecode removal, not another removal', async () => {
  const other = `${SITE}/vllm/models/other/.wh.model.py`;
  const result = await run(world({ extraPatchLayer: [{ path: other }] }));

  assert.equal(result.status, 'fail');
  assert.ok(findings(result).some((f) => f.verdict === 'unexplained' && /other\/model\.py$/.test(f.path)), JSON.stringify(findings(result)));
});

test('the patched model file and the copied profile count as same-as-source, not merely explained', async () => {
  const result = await run(world());
  const [patchLayer, , profileLayer] = result.layers;

  assert.equal(patchLayer.counts.same, 1);
  assert.equal(profileLayer.counts.same, 1);
  assert.deepEqual(patchLayer.explained.map((g) => g.why ?? g.reason ?? '').filter((w) => /bytecode/.test(w)).length > 0 || JSON.stringify(patchLayer.explained).includes('stale bytecode'), true);
});

test('cp pairs: quoted and plain paths, flags skipped; globs and redirections are not taken', () => {
  assert.deepEqual(cpPairs('if [ -n "x" ]; then cp "/tmp/profiles/a.json" /opt/trishool/engine_profile.json; fi'), [{ from: 'tmp/profiles/a.json', to: 'opt/trishool/engine_profile.json' }]);
  assert.deepEqual(cpPairs('cp -a /a/b /c/d && echo ok'), [{ from: 'a/b', to: 'c/d' }]);
  assert.deepEqual(cpPairs('cp /tmp/*.json /opt/'), []);
  assert.deepEqual(cpPairs('scp host:/a /b; mycp /a /b'), []);
});
