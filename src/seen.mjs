// The releases whose images this machine already rebuilt from source. A box's release is followed
// automatically (no pinning): the first time a compose is seen, its images get the full check even
// under --no-images, and only a full pass is written here. Later quick runs on the same compose
// then skip the images. Keyed by compose hash; each entry lists the image refs that passed, so an
// image the file has not seen (say, an engine the keyset names apart from the compose) is checked.
// Plain JSON: delete the file to check everything again.

import { mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';

export const DEFAULT_STATE = join(homedir(), '.cache', 'trishool-verify', 'seen.json');

/** A state store on a file. read() never throws: an unreadable or malformed file is an empty one. */
export function fileState(path = DEFAULT_STATE) {
  let cache;
  const read = () => {
    if (cache) return cache;
    try {
      const body = JSON.parse(readFileSync(path, 'utf8'));
      cache = body && typeof body.composes === 'object' && body.composes !== null ? body : { version: 1, composes: {} };
    } catch {
      cache = { version: 1, composes: {} };
    }
    return cache;
  };
  return {
    path,
    /** The entry for a compose hash, or undefined. */
    get: (composeHash) => read().composes[composeHash],
    /** Record a compose whose images all passed (refs = the image refs checked). */
    record(composeHash, entry) {
      const body = read();
      body.composes[composeHash] = entry;
      mkdirSync(dirname(path), { recursive: true });
      const tmp = `${path}.${process.pid}.tmp`;
      writeFileSync(tmp, `${JSON.stringify(body, null, 2)}\n`);
      renameSync(tmp, path);
    },
  };
}

/** An in-memory store, for tests. */
export function memoryState(initial = {}) {
  const composes = { ...initial };
  return { path: '(memory)', get: (h) => composes[h], record: (h, e) => { composes[h] = e; }, composes };
}
