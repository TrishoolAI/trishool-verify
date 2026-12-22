// A debug quote for the tests: the given TDX quote (hex) with the TD DEBUG bit (bit 0 of td_attributes) set.
export function debugQuote(quoteHex, at = 168) {
  const bytes = Buffer.from(quoteHex, 'hex');
  bytes[at] |= 0x01;
  return bytes.toString('hex');
}
