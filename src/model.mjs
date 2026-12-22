// Model (weights): the website's Check now Model row, here. The proven keyset names the weights it
// serves (subject.manifest_hash) and their model release (subject.model_release_id); Trishool's
// public list (/v1/public/attestations) publishes, per model release, one manifest per box type, and
// names each serving box's type. PASS when the keyset's hash is the one published for this model
// release on this box's type. A keyset with no weights hash is N/A, as the website shows it ("No
// weights hash"); anything that cannot be matched (model release or box not on the list) fails.

export const LINE_ID = 'weights';
const TITLE = "the weights hash in the proof is the published one for this model on this box's type";
const line = (status, detail, evidence = {}) => ({ id: LINE_ID, title: TITLE, status, detail, evidence });
const bare = (hash) => (typeof hash === 'string' ? hash.toLowerCase().replace(/^sha256:/, '') : null);
const short = (hash) => `${hash.slice(0, 12)}…`;

export function checkWeights({ subject, serverId, models, boxes, listError, keysetProven }) {
  const manifest = bare(subject?.manifest_hash);
  if (!manifest) return line('n/a', 'the proof names no weights hash, so there is no Model claim to check (the website shows "No weights hash")');
  if (!keysetProven) return line('fail', 'not checked: Hardware, Fresh and Code (id-1..id-4) did not all pass, so the keyset naming the weights is not proven');
  if (listError) return line('fail', `Trishool's list could not be read: ${listError}`);
  const release = subject.model_release_id;
  const model = (models ?? []).find((m) => m.model_release_id === release);
  const box = (boxes ?? []).find((b) => b.box_id === serverId);
  const evidence = { manifest_hash: manifest, model_release_id: release ?? null, box_type: box?.box_type ?? null };
  if (!model) return line('fail', `model release ${release ?? '(none named)'} is not on Trishool's list`, evidence);
  if (!box) return line('fail', `box ${serverId ?? '?'} is not on Trishool's list of serving boxes, so its type (and its published manifest) is unknown`, evidence);
  const published = bare((model.box_manifests ?? []).find((b) => b.box_type === box.box_type)?.manifest_hash);
  evidence.published = published;
  if (published !== manifest) {
    return line('fail', `${short(manifest)} is not the published manifest for ${model.model_id ?? release} on ${box.box_type}${published ? ` (published: ${short(published)})` : ' (none published for that box type)'}`, evidence);
  }
  return line('pass', `${short(manifest)} = the published manifest for ${model.model_id ?? release} on ${box.box_type} (model release ${release})`, evidence);
}
