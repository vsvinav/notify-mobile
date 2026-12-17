import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { personaName } from '../src/persona.mjs';
import { personaName as browserPersonaName } from '../public/persona.mjs';

test('persona display name capitalises each dash-separated word', () => {
  assert.equal(personaName('digital-vinav'), 'Digital Vinav');
  assert.equal(personaName('ops-bot'), 'Ops Bot');
  assert.equal(personaName('solo'), 'Solo');
  assert.equal(personaName('a--b'), 'A B');
  assert.equal(personaName(''), '');
  assert.equal(personaName('Bad!'), '');
  assert.equal(personaName(undefined), '');
});

test('the browser copy of the persona module matches the Node copy', async () => {
  const [node, browser] = await Promise.all(['src', 'public'].map(d => readFile(new URL(`../${d}/persona.mjs`, import.meta.url), 'utf8')));
  assert.equal(browser, node);
  assert.equal(browserPersonaName('ops-bot'), personaName('ops-bot'));
});
