/* Офлайн-кеш приложения.
   Меняйте CACHE_VERSION при обновлении файлов.

   Важно: страницы и скрипты берутся сначала из сети, чтобы новая
   версия появлялась сразу, а не через сутки. Из кеша — только если
   сети нет. */

const CACHE_VERSION = 'sopt-lic-v3';

const FILES = [
  './',
  './index.html',
  './app.js',
  './manifest.webmanifest',
  './icon-192.png',
  './icon-512.png',
  './icon-512-maskable.png'
];

self.addEventListener('install', function (event) {
  event.waitUntil(
    caches.open(CACHE_VERSION).then(function (cache) {
      return cache.addAll(FILES);
    }).then(function () {
      return self.skipWaiting();
    })
  );
});

self.addEventListener('activate', function (event) {
  event.waitUntil(
    caches.keys().then(function (keys) {
      return Promise.all(keys.map(function (k) {
        if (k !== CACHE_VERSION) return caches.delete(k);
      }));
    }).then(function () {
      return self.clients.claim();
    })
  );
});

function isFreshNeeded(request, url) {
  if (request.mode === 'navigate') return true;
  if (url.pathname === '/' || url.pathname.endsWith('/')) return true;
  return /\.(html|js|webmanifest)$/i.test(url.pathname);
}

self.addEventListener('fetch', function (event) {
  if (event.request.method !== 'GET') return;

  const url = new URL(event.request.url);
  if (url.origin !== self.location.origin) return;

  if (isFreshNeeded(event.request, url)) {
    event.respondWith(
      fetch(event.request, { cache: 'no-store' })
        .then(function (resp) {
          const copy = resp.clone();
          caches.open(CACHE_VERSION).then(function (cache) {
            cache.put(event.request, copy);
          });
          return resp;
        })
        .catch(function () {
          return caches.match(event.request).then(function (cached) {
            return cached || caches.match('./index.html');
          });
        })
    );
    return;
  }

  event.respondWith(
    caches.match(event.request).then(function (cached) {
      if (cached) return cached;
      return fetch(event.request);
    })
  );
});
