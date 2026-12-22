// Plain names (22 Dec): every check line carries the website's name (Check now's rows: Hardware, Fresh,
// Private, Code, ZDR, GPU, Model; Receipts' Signed and "Your bytes"; the Rebuild tab), the old id kept
// as a tag. Lines come out in the website's order; checks one website row combines sit under that name.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { nameOf, inWebsiteOrder, showLine, NAMES } from '../src/names.mjs';

test('every check id has its plain name', () => {
  assert.deepEqual(
    ['id-1', 'id-2', 'id-3', 'id-6.mlkem', 'id-6', 'id-5', 'id-4', 'release', 'gpu.fresh', 'image:trishool-agent', 'images', 'report'].map(nameOf),
    ['Hardware', 'Fresh', 'Fresh', 'Private', 'Private', 'Keys', 'Code', 'Code', 'GPU', 'Rebuild', 'Rebuild', 'Proof'],
  );
  assert.deepEqual(
    ['receipt.format', 'receipt.signature', 'receipt.key', 'receipt.release', 'receipt.weights', 'weights', 'receipt.request', 'receipt.answer'].map(nameOf),
    ['Signed', 'Signed', 'Signed', 'Code', 'Model', 'Model', 'Your bytes', 'Your bytes'],
  );
});

test('Private reads End to End Encrypted (VarKrishin, 22 Dec), as the website\'s row does', () => {
  assert.match(NAMES.find((n) => n.name === 'Private').meaning, /^End to End Encrypted/);
});

test('an id with no name keeps its id as the name (never dropped)', () => {
  assert.equal(nameOf('something-new'), 'something-new');
});

test('names follow the website: Check now\'s rows keep its order', () => {
  const checkNow = ['Hardware', 'Fresh', 'Private', 'Code', 'ZDR', 'GPU', 'Model'];
  const order = NAMES.map((n) => n.name).filter((n) => checkNow.includes(n));
  assert.deepEqual(order, checkNow);
});

test('lines are put in the website\'s order; ids under one name keep their own order; unknown ids go last; lines of one rank keep the order they came in', () => {
  const ids = ['report', 'id-1', 'id-2', 'id-3', 'id-4', 'id-6', 'release', 'id-5', 'id-6.mlkem', 'gpu.fresh', 'image:b', 'image:a', 'zzz'];
  const shuffled = [...ids].reverse().map((id) => ({ id }));
  assert.deepEqual(inWebsiteOrder(shuffled).map((l) => l.id), ['report', 'id-1', 'id-2', 'id-3', 'id-6.mlkem', 'id-6', 'id-5', 'id-4', 'release', 'gpu.fresh', 'image:a', 'image:b', 'zzz']);
});

test('a printed line: status, the plain name, the id in brackets, then the title; the detail below', () => {
  const out = showLine({ id: 'id-1', name: 'Hardware', status: 'pass', title: 'quote verifies', detail: 'Intel root' });
  const [first, second] = out.split('\n');
  assert.match(first, /^PASS Hardware \(id-1\)\s+quote verifies$/);
  assert.match(second, /^\s+Intel root$/);
  assert.equal(first.indexOf('quote'), second.indexOf('Intel'));
  assert.match(showLine({ id: 'image:trishool-training', status: 'fail', title: 't' }), /^FAIL Rebuild \(image:trishool-training\) +t$/);
});
