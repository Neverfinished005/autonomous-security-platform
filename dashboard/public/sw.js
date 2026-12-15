/*
 * Offline shell for the dashboard. Hand-written and dependency-free, like the server it is served by.
 *
 * Cached: index.html as the app shell, and the hashed files under /assets/. Those names are produced by
 * the build and never change contents, so cache-first is safe; a new build writes new names and the old
 * cache is dropped whole on activate.
 *
 * Never cached: /api/ and /auth/. Those responses belong to one signed-in GitHub user, and Cache Storage
 * is shared by everyone who opens this origin in this browser profile. A findings payload left there
 * would hand the next person the last person's tenant data. They always go to the network, and offline
 * the app says so instead of showing stale findings.
 *
 * The server falls back to index.html for any path it does not recognise, so a missing asset answers 200
 * with HTML. Caching that under an asset URL would break the app until storage was cleared by hand, so
 * every write checks the content type first.
 */

const VERSION = 'autosp-shell-v1';
const SHELL = '/';

const isHtml = (res) => (res.headers.get('Content-Type') || '').includes('text/html');
const cacheable = (res) => res && res.ok && res.type === 'basic';

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(VERSION)
      .then((cache) => cache.add(new Request(SHELL, { cache: 'reload' })))
      .then(() => self.skipWaiting())
      .catch(() => self.skipWaiting())
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== VERSION).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('message', (event) => {
  if (event.data === 'skip-waiting') self.skipWaiting();
});

self.addEventListener('fetch', (event) => {
  const req = event.request;
  if (req.method !== 'GET') return;

  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;
  if (url.pathname.startsWith('/api/') || url.pathname.startsWith('/auth/')) return;

  // a page load: fresh shell when the server answers, the stored one when it does not
  if (req.mode === 'navigate') {
    event.respondWith(
      fetch(req)
        .then((res) => {
          if (cacheable(res) && isHtml(res)) {
            const copy = res.clone();
            caches.open(VERSION).then((cache) => cache.put(SHELL, copy)).catch(() => {});
          }
          return res;
        })
        .catch(() => caches.match(SHELL).then((hit) => hit || Response.error()))
    );
    return;
  }

  // hashed build output: immutable, so answer from the cache and fill it on first sight
  if (url.pathname.startsWith('/assets/')) {
    event.respondWith(
      caches.match(req).then((hit) => hit || fetch(req).then((res) => {
        if (cacheable(res) && !isHtml(res)) {
          const copy = res.clone();
          caches.open(VERSION).then((cache) => cache.put(req, copy)).catch(() => {});
        }
        return res;
      }))
    );
    return;
  }

  // icons, favicon, manifest: show what is stored, refresh it in the background
  event.respondWith(
    caches.match(req).then((hit) => {
      const live = fetch(req).then((res) => {
        if (cacheable(res) && !isHtml(res)) {
          const copy = res.clone();
          caches.open(VERSION).then((cache) => cache.put(req, copy)).catch(() => {});
        }
        return res;
      });
      return hit || live;
    })
  );
});
