// TDX debug mode: a box whose TD runs with the DEBUG attribute fails Hardware (id-1), as the website's
// Check now and the platform do (bit 0 of td_attributes, the TUD byte). A debug TD lets the host read
// and change the box's memory, so a genuine quote proves nothing private about it.
//
// Read from the same quote bytes id-1 verified, so it holds whichever verifier ran. @phala/dcap-qvl
// (under @phala/aci-verifier) already refuses a debug TD by default ("Debug mode is enabled"); this
// check does not lean on that default, and it says the failure in plain words either way.

export const DEBUG_TEXT = "TDX debug mode is on: the host can read the box's memory";

const hex = (v) => String(v ?? '').toLowerCase().replace(/^0x/, '');

// TD report body: TEE_TCB_SVN (16), MRSEAM (48), MRSIGNERSEAM (48), SEAM_ATTRIBUTES (8), then
// TD_ATTRIBUTES (8). The body starts after the 48-byte header (v4), plus body type (2) and size (4) in v5.
const TD_ATTRIBUTES_IN_BODY = 120;
const BODY_AT = { 4: 48, 5: 54 };
const DEBUG_BIT = 0x01;

/**
 * Whether a raw TDX quote (hex) has the TD DEBUG attribute set: true, false, or null when the quote
 * cannot be read (not hex, too short, an unknown version).
 */
export function quoteIsDebug(quoteHex) {
  const text = hex(quoteHex);
  if (!/^([0-9a-f]{2})+$/.test(text)) return null;
  const bytes = Buffer.from(text, 'hex');
  if (bytes.length < 2) return null;
  const body = BODY_AT[bytes.readUInt16LE(0)];
  if (body === undefined || bytes.length < body + TD_ATTRIBUTES_IN_BODY + 8) return null;
  return (bytes[body + TD_ATTRIBUTES_IN_BODY] & DEBUG_BIT) !== 0;
}

/** dcap-qvl's own refusal of a debug TD, as it surfaces in a failed quote's detail. */
const refusedAsDebug = (detail) => /debug mode is enabled/i.test(String(detail ?? ''));

/**
 * The id-1 line after the debug check: a pass on a debug quote becomes a fail, and a fail that is
 * dcap-qvl's debug refusal gets the plain text. Any other line is returned as it was.
 */
export function withDebugCheck(line, quoteHex) {
  if (line.status === 'pass' && quoteIsDebug(quoteHex) === true) return { ...line, status: 'fail', detail: DEBUG_TEXT };
  if (line.status === 'fail' && refusedAsDebug(line.detail)) return { ...line, detail: DEBUG_TEXT };
  return line;
}
