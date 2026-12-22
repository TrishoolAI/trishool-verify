// TDX debug mode fails Hardware (id-1), as the website's Check now and the platform do: bit 0 of
// td_attributes in the quote. "No" cases first. The debug quote is the real dev quote with that one bit set.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { debugQuote as makeDebug } from './support/debug-quote.mjs';
import { quoteIsDebug, withDebugCheck, DEBUG_TEXT } from '../src/debug.mjs';

const dev = JSON.parse(readFileSync(new URL('./fixtures/dev-receipt-22dec.json', import.meta.url), 'utf8'));
const NORMAL = dev.evidence.evidence.cpu.quote;
const debugQuote = (q = NORMAL, at = 168) => makeDebug(q, at);

test('a debug quote is debug; the real dev quote is not', () => {
  assert.equal(quoteIsDebug(debugQuote()), true);
  assert.equal(quoteIsDebug(NORMAL), false);
});

test('a v5 quote is read after its body type and size (td_attributes at 174)', () => {
  const v5 = Buffer.alloc(632);
  v5.writeUInt16LE(5, 0);
  assert.equal(quoteIsDebug(v5.toString('hex')), false);
  assert.equal(quoteIsDebug(debugQuote(v5.toString('hex'), 174)), true);
  assert.equal(quoteIsDebug(debugQuote(v5.toString('hex'), 168)), false);
});

test('a quote that cannot be read is not called debug or not debug', () => {
  for (const q of [undefined, '', 'zz', '0400', Buffer.alloc(632).toString('hex')]) assert.equal(quoteIsDebug(q), null, String(q).slice(0, 8));
});

test('id-1: a pass on a debug quote fails, in plain words; a pass on a normal quote is kept', () => {
  const pass = { id: 'id-1', status: 'pass', detail: 'TDX quote verified to the Intel root (TCB UpToDate)' };

  assert.deepEqual(withDebugCheck(pass, debugQuote()), { ...pass, status: 'fail', detail: DEBUG_TEXT });
  assert.equal(DEBUG_TEXT, "TDX debug mode is on: the host can read the box's memory");
  assert.deepEqual(withDebugCheck(pass, NORMAL), pass);
});

test("id-1: dcap-qvl's own debug refusal gets the same plain words; other failures keep theirs", () => {
  const refused = { id: 'id-1', status: 'fail', detail: 'quote did not verify: Debug mode is enabled' };
  const other = { id: 'id-1', status: 'fail', detail: 'quote did not verify: TCB status is invalid: Revoked' };

  assert.equal(withDebugCheck(refused, NORMAL).detail, DEBUG_TEXT);
  assert.deepEqual(withDebugCheck(other, NORMAL), other);
});
