import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import vm from 'node:vm';

async function loadWorker() {
  const listeners = {}, shown = [];
  const self = {
    addEventListener: (type, fn) => { listeners[type] = fn; },
    registration: { showNotification: async (title, options) => { shown.push({ title, ...options }); } },
    location: { origin: 'https://notify.local' }, clients: {}, skipWaiting() {}
  };
  const context = vm.createContext({ self, caches: {}, fetch: () => {}, URL });
  vm.runInContext(await readFile(new URL('../public/sw.js', import.meta.url), 'utf8'), context);
  const push = payload => {
    listeners.push({ data: payload === null ? null : { json: () => { if (payload === undefined) throw new SyntaxError('bad json'); return payload; } }, waitUntil: () => {} });
    return shown.at(-1);
  };
  return { push };
}

const TAIL = ' Open the app to review on your local network.';
const generic = { title: 'Notify', body: 'Notify needs you.' + TAIL, tag: 'notify-attention' };

test('the service worker rebuilds alert text from the known tag and a display-name shaped title', async () => {
  const { push } = await loadWorker();
  assert.partialDeepStrictEqual(push({ title: 'Ops Bot', body: 'ignored secret', tag: 'notify-approval', url: 'https://evil.test' }),
    { title: 'Ops Bot', body: 'Ops Bot needs a decision.' + TAIL, tag: 'notify-approval', data: { url: '/' } });
  assert.partialDeepStrictEqual(push({ title: 'Ops Bot', tag: 'notify-urgent' }),
    { title: 'Ops Bot', body: 'Ops Bot: something urgent.' + TAIL, tag: 'notify-urgent', renotify: true });
  assert.partialDeepStrictEqual(push({ title: 'Ops Bot', tag: 'notify-digest' }),
    { body: 'Ops Bot: your digest is ready.' + TAIL, tag: 'notify-digest', renotify: false });
});

test('the service worker falls back to the generic alert for unknown tags, prototype keys and odd titles', async () => {
  const { push } = await loadWorker();
  for (const tag of ['constructor', 'toString', '__proto__', 'hasOwnProperty', 'notify-attention', 'notify-bogus', 'NOTIFY-URGENT', '', 7, undefined]) {
    assert.partialDeepStrictEqual(push({ title: 'Ops Bot', tag }), generic, String(tag));
  }
  for (const title of ['ops bot', 'Ops  Bot', 'Ops-Bot', 'Click http://evil.test', 'A'.repeat(33), '', 5, undefined]) {
    assert.partialDeepStrictEqual(push({ title, tag: 'notify-approval' }), generic, String(title));
  }
  assert.partialDeepStrictEqual(push(undefined), generic, 'unparseable');
  assert.partialDeepStrictEqual(push(null), generic, 'no data');
});
