import test from 'node:test';
import assert from 'node:assert/strict';
import { CATEGORIES, RANK, validSignal, pickSignal, strongerSignal } from '../src/attention-signal.mjs';

test('signal validation accepts only the fixed category and persona vocabulary', () => {
  assert.deepEqual(CATEGORIES, ['approval', 'urgent', 'digest', 'info']);
  assert.equal(validSignal({}), true);
  assert.equal(validSignal({ category: 'urgent' }), true);
  assert.equal(validSignal({ category: 'urgent', persona: 'digital-vinav' }), true);
  assert.equal(validSignal({ category: 'panic' }), false);
  assert.equal(validSignal({ persona: 'Digital Vinav' }), false);
  assert.equal(validSignal({ persona: 'a'.repeat(33) }), false);
  assert.equal(validSignal({ category: 'urgent', request: 'private' }), false, 'no other keys');
  assert.equal(validSignal(null), false);
});

test('pickSignal keeps only the signal fields and drops unknown values', () => {
  assert.deepEqual(pickSignal({ category: 'digest', persona: 'digital-vinav', title: 'x' }),
    { category: 'digest', persona: 'digital-vinav' });
  assert.deepEqual(pickSignal({ category: 'nope', persona: 'digital-vinav' }), { persona: 'digital-vinav' });
  assert.deepEqual(pickSignal({}), {});
  assert.deepEqual(pickSignal(undefined), {});
});

test('strongerSignal prefers the higher-ranked category and its persona', () => {
  assert.equal(RANK.approval > RANK.urgent && RANK.urgent > RANK.digest && RANK.digest > RANK.info, true);
  assert.deepEqual(strongerSignal({ category: 'digest', persona: 'digital-vinav' }, { category: 'approval' }),
    { category: 'approval' });
  assert.deepEqual(strongerSignal({ category: 'approval' }, { category: 'digest', persona: 'digital-vinav' }),
    { category: 'approval' });
  assert.deepEqual(strongerSignal({}, { category: 'urgent', persona: 'digital-vinav' }),
    { category: 'urgent', persona: 'digital-vinav' });
  assert.deepEqual(strongerSignal({ category: 'urgent' }, {}), { category: 'urgent' });
  assert.deepEqual(strongerSignal({ category: 'urgent', persona: 'digital-vinav' }, { category: 'urgent' }),
    { category: 'urgent', persona: 'digital-vinav' }, 'equal rank keeps the current signal');
});
