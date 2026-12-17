const CACHE = 'notify-shell-v5';
const SHELL = ['/', '/index.html', '/app.mjs', '/workspace.mjs', '/styles.css', '/manifest.webmanifest', '/icon-192.png', '/icon-512.png'];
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
// Only these fixed bodies are ever shown; push-provided request content, URLs and actions are ignored.
const GENERIC_BODY = 'Notify needs you. Open the app to review on your local network.';
const BODIES = new Set([
  GENERIC_BODY,
  'Digital Vinav needs a decision. Open the app to review on your local network.',
  'Digital Vinav: something urgent. Open the app to review on your local network.',
  'Digital Vinav: your digest is ready. Open the app to review on your local network.'
]);
self.addEventListener('push', event => {
  let data = {};
  try { data = event.data ? event.data.json() : {}; } catch { data = {}; }
  const body = BODIES.has(data.body) ? data.body : GENERIC_BODY;
  const title = body.startsWith('Digital Vinav') ? 'Digital Vinav' : 'Notify';
  const tag = /^notify-[a-z]+$/.test(data.tag || '') ? data.tag : 'notify-attention';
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
