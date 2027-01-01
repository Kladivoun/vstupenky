// (c) 2026 KeCl v1.5
// Uloží appku do zařízení, aby se otevřela i bez signálu. Vstupenky samotné drží IndexedDB.
// S každou novou verzí appky zvyš i číslo zde.
const CACHE = 'vstupenky-1.5';
const SHELL = ['./', 'manifest.webmanifest', 'icons/icon-180.png', 'icons/icon-192.png', 'icons/icon-512.png', 'icons/portal.png',
  'lib/jsQR.js', 'lib/pdf-lib.min.js', 'lib/pdf.min.mjs', 'lib/pdf.worker.min.mjs',
  'lib/archivo-latin-wght-normal.woff2', 'lib/archivo-latin-ext-wght-normal.woff2'];

self.addEventListener('install', e => e.waitUntil(
  caches.open(CACHE).then(c => c.addAll(SHELL.map(u => new Request(u, { cache: 'reload' })))).then(() => self.skipWaiting())));

// Ostatní Kefovy appky jsou na stejné doméně, mazat se smí jen vlastní staré verze.
self.addEventListener('activate', e => e.waitUntil(
  caches.keys().then(ks => Promise.all(ks.filter(k => k.startsWith('vstupenky-') && k !== CACHE).map(k => caches.delete(k)))).then(() => self.clients.claim())));

self.addEventListener('fetch', e => {
  const url = new URL(e.request.url), root = new URL('./', self.location).href;
  if (e.request.method !== 'GET' || !url.href.startsWith(root)) return;
  if (e.request.mode === 'navigate') {
    if (url.pathname !== new URL(root).pathname && !url.pathname.endsWith('/index.html')) return;
    // Nová verze z internetu; když do 3 s nedorazí (slabý signál u vchodu), otevře se uložená.
    e.respondWith((async () => {
      const cache = await caches.open(CACHE), saved = await cache.match('./');
      const net = fetch(e.request).then(r => { if (r.ok) cache.put('./', r.clone()); return r; });
      if (!saved) return net;
      net.catch(() => {});
      return Promise.race([net.then(r => r.ok ? r : saved, () => saved), new Promise(ok => setTimeout(ok, 3000, saved))]);
    })());
    return;
  }
  e.respondWith(caches.open(CACHE).then(c => c.match(e.request)).then(r => r || fetch(e.request)));
});
