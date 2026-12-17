const CACHE = 'notify-shell-v6';
const SHELL = ['/', '/index.html', '/app.mjs', '/workspace.mjs', '/persona.mjs', '/styles.css', '/manifest.webmanifest', '/icon-192.png', '/icon-512.png'];
self.addEventListener('install', event => {
  event.waitUntil(caches.open(CACHE).then(cache => cache.addAll(SHELL)));
  self.skipWaiting();
});
self.addEventListener('activate', event => {
  event.waitUntil(caches.keys().then(keys => Promise.all(keys.filter(key => key !== CACHE).map(key => caches.delete(key))))
    .then(() => self.clients.claim()));
});
self.addEventListener('fetch', event => {
  const url = new URL(event.request.url);
  if (event.request.method !== 'GET' || url.origin !== self.location.origin || url.search || !SHELL.includes(url.pathname)) return;
  event.respondWith(fetch(event.request).then(response => {
    if (response.ok) {
      const copy = response.clone();
      event.waitUntil(caches.open(CACHE).then(cache => cache.put(event.request, copy)));
    }
    return response;
  }).catch(() => caches.match(event.request)));
});
// The body is rebuilt here from the category tag and a persona display name of the fixed shape;
// push-provided body text, URLs and actions are ignored.
const GENERIC_BODY = 'Notify needs you. Open the app to review on your local network.';
const TAIL = ' Open the app to review on your local network.';
const BODIES = {
  'notify-approval': name => `${name} needs a decision.`,
  'notify-urgent': name => `${name}: something urgent.`,
  'notify-digest': name => `${name}: your digest is ready.`
};
self.addEventListener('push', event => {
  let data = {};
  try { data = event.data ? event.data.json() : {}; } catch { data = {}; }
  const known = typeof data.tag === 'string' && /^notify-(approval|urgent|digest)$/.test(data.tag);
  const named = known && typeof data.title === 'string' && data.title.length <= 32 && /^[A-Z][a-z]*( [A-Z][a-z]*)*$/.test(data.title);
  const title = named ? data.title : 'Notify';
  const body = named ? BODIES[data.tag](title) + TAIL : GENERIC_BODY;
  const tag = named ? data.tag : 'notify-attention';
  event.waitUntil(self.registration.showNotification(title, {
    body, icon: '/icon-192.png', badge: '/icon-192.png', tag, renotify: tag === 'notify-urgent',
    data: { url: '/' }
  }));
});
self.addEventListener('notificationclick', event => {
  event.notification.close();
  event.waitUntil(self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then(async clients => {
    const existing = clients.find(client => new URL(client.url).origin === self.location.origin);
    if (existing) {
      await existing.focus();
      existing.postMessage({ type: 'refresh' });
    } else {
      await self.clients.openWindow('/');
    }
  }));
});
