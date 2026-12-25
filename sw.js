/* Офлайн-кеш приложения.
   Меняйте CACHE_VERSION при обновлении файлов.

   Важно: страницы и скрипты берутся сначала из сети, чтобы новая
   версия появлялась сразу, а не через сутки. Из кеша — только если
   сети нет. */

const CACHE_PREFIX = 'sopt-lic-';
const CACHE_VERSION = CACHE_PREFIX + 'v4.1';

const FILES = [
  './',
  './index.html',
  './app.js?v=4.1',
  './manifest.webmanifest',
  './logo.png',
  './icon-192.png?v=4.1',
  './icon-512.png?v=4.1',
  './icon-512-maskable.png?v=4.1'
];

self.addEventListener('install', function (event) {
  event.waitUntil(
    caches.open(CACHE_VERSION).then(function (cache) {
      return cache.addAll(FILES.map(function (path) {
        return new Request(new URL(path, self.location.href), { cache: 'reload' });
      }));
    }).then(function () {
      return self.skipWaiting();
    })
  );
});

self.addEventListener('activate', function (event) {
  event.waitUntil(
    self.clients.claim().then(function () {
      return caches.keys();
    }).then(function (keys) {
      return Promise.all(keys.map(function (k) {
        if (k.startsWith(CACHE_PREFIX) && k !== CACHE_VERSION) return caches.delete(k);
      }));
    })
  );
});

async function networkFirst(request) {
  const cache = await caches.open(CACHE_VERSION);
  try {
    const response = await fetch(request, { cache: 'no-store' });
    if (response.ok) await cache.put(request, response.clone()).catch(function () {});
    return response;
  } catch (e) {
    const cached = await cache.match(request);
    if (cached) return cached;
    if (request.mode === 'navigate') {
      const index = await cache.match('./index.html');
      if (index) return index;
    }
    return Response.error();
  }
}

self.addEventListener('fetch', function (event) {
  if (event.request.method !== 'GET') return;

  const url = new URL(event.request.url);
  if (!url.href.startsWith(self.registration.scope)) return;

  if (event.request.mode === 'navigate' || /\.(html|js|webmanifest)$/i.test(url.pathname)) {
    event.respondWith(networkFirst(event.request));
    return;
  }

  event.respondWith(
    caches.open(CACHE_VERSION).then(function (cache) {
      return cache.match(event.request);
    }).then(function (cached) {
      return cached || fetch(event.request);
    })
  );
});
