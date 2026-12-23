// One set of plain names (22 Dec): each check line is shown under the website's name for it, with its
// id kept as a tag. The names are the website's: Check now's rows (Hardware, Fresh, Private, Code, ZDR,
// GPU, Model), the Receipts card's Signed and "Your bytes", and the Rebuild tab. Where one website row
// covers several checks, those checks sit together under that name. ZDR has no line of its own here:
// it rests on Code, as it does on the website.

/** In the website's order; within a name, ids in this order. `prefix` matches ids that start with it. */
export const NAMES = [
  { name: 'Proof', ids: ['report'], meaning: 'the gateway answered with a proof for our nonce' },
  { name: 'Signed', ids: ['receipt.format', 'receipt.signature', 'receipt.key'], meaning: "the receipt is well formed and signed by the attested box's key" },
  { name: 'Hardware', ids: ['id-1'], meaning: "a real Intel TDX machine: the quote chains to Intel's root" },
  { name: 'Fresh', ids: ['id-2', 'id-3'], meaning: "the proof names our nonce and the box's keys, and the keys are still in force" },
  { name: 'Private', ids: ['id-6.mlkem', 'id-6'], meaning: 'End to End Encrypted (ML-KEM, sealed to the proven key; only this box opens it)' },
  { name: 'Keys', ids: ['id-5'], meaning: "the box's private keys come from a key service we name (our KMS or Phala's)" },
  { name: 'Code', ids: ['id-4', 'release', 'pre-launch', 'receipt.release'], meaning: "the code that booted is measured into the quote and is a release on Trishool's published list; its pre-launch script is none or one Trishool reviewed" },
  { name: 'ZDR', ids: [], meaning: 'no request logging: rests on Code (no line of its own)' },
  { name: 'GPU', ids: ['gpu.fresh'], meaning: "NVIDIA signed a fresh report over our nonce for the same GPUs the box booted with" },
  { name: 'Model', ids: ['weights', 'receipt.weights'], meaning: "the weights hash in the proof is the published one for the model's release on this box's type" },
  { name: 'Rebuild', ids: ['images'], prefix: 'image:', meaning: "each image the box runs rebuilds from Trishool's public source" },
  { name: 'Your bytes', ids: ['receipt.request', 'receipt.answer'], meaning: 'the request and answer hashes in the receipt are yours' },
];

function place(id) {
  for (const [rank, entry] of NAMES.entries()) {
    const at = entry.ids.indexOf(id);
    if (at >= 0) return { name: entry.name, rank, at };
    if (entry.prefix && id.startsWith(entry.prefix)) return { name: entry.name, rank, at: entry.ids.length };
  }
  return { name: id, rank: NAMES.length, at: 0 };
}

/** The plain name of a check id; an id with no name keeps its id. */
export const nameOf = (id) => place(id).name;

/** The lines in the website's order (stable: lines of one rank keep the order they came in). */
export function inWebsiteOrder(lines) {
  return lines
    .map((line, index) => ({ line, index, ...place(line.id) }))
    .sort((a, b) => a.rank - b.rank || a.at - b.at || a.index - b.index)
    .map(({ line }) => line);
}

/** Each line with its plain name, in the website's order. */
export const named = (lines) => inWebsiteOrder(lines).map((line) => ({ ...line, name: nameOf(line.id) }));

const WIDTH = 28;
/** `PASS Hardware (id-1)        title`, then the detail under the title. */
export function showLine(line) {
  const label = `${line.name ?? nameOf(line.id)} (${line.id})`;
  const head = `${String(line.status).toUpperCase().padEnd(4)} ${label.padEnd(WIDTH)} `;
  return `${head}${line.title}${line.detail ? `\n${' '.repeat(head.length)}${line.detail}` : ''}`;
}
