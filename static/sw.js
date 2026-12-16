// Service worker: keeps the app shell, the scam guide and the emergency steps available offline (NFR8).
const CACHE = "scamhelp-v1";
const SHELL = ["/", "/static/style.css", "/static/app.js", "/static/icon.svg", "/static/manifest.json", "/api/guide",
  "/api/help?situation=paid", "/api/help?situation=shared_code", "/api/help?situation=shared_data"];
self.addEventListener("install", e => e.waitUntil(caches.open(CACHE).then(c => c.addAll(SHELL)).then(() => self.skipWaiting())));
self.addEventListener("activate", e => e.waitUntil(self.clients.claim()));
self.addEventListener("fetch", e => {
  const url = new URL(e.request.url);
  if (e.request.method !== "GET") return;                       // checks always need the server
  if (url.pathname === "/api/guide" || url.pathname === "/api/help" || url.pathname === "/api/alerts") {
    // network first, cached copy when offline
    e.respondWith(fetch(e.request).then(r => { const c = r.clone(); caches.open(CACHE).then(cc => cc.put(e.request, c)); return r; })
      .catch(() => caches.match(e.request)));
    return;
  }
  e.respondWith(caches.match(e.request).then(r => r || fetch(e.request)));
});
