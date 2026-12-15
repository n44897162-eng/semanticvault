// Service worker: caches only the application shell.  API responses, decrypted
// metadata and content never enter Cache Storage.
// scripts/build-web.mjs replaces this value with sv-shell-<hash of the built
// index.html + styles.css + app.js>. A changed build therefore installs a new
// worker, whose activate handler drops the previous shell, so a deployment
// never mixes a fresh index.html with a stale app.js.
const SHELL_CACHE = "sv-shell-dev";
const SHELL = ["./", "./index.html", "./app.js", "./styles.css"];

self.addEventListener("install", (event) => {
  event.waitUntil(caches.open(SHELL_CACHE).then((cache) => cache.addAll(SHELL)).then(() => self.skipWaiting()));
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches.keys().then((keys) => Promise.all(keys.filter((key) => key !== SHELL_CACHE).map((key) => caches.delete(key)))).then(() => self.clients.claim()),
  );
});

self.addEventListener("fetch", (event) => {
  const request = event.request;
  const url = new URL(request.url);
  if (request.method !== "GET" || url.pathname.startsWith("/v1/")) return; // never cache API traffic
  if (url.origin !== self.location.origin) return;
  event.respondWith(
    caches.match(request).then((cached) => cached ?? fetch(request).then((response) => {
      if (response.ok && (url.pathname.endsWith(".js") || url.pathname.endsWith(".css") || url.pathname.endsWith(".html") || url.pathname.endsWith("/"))) {
        const copy = response.clone();
        caches.open(SHELL_CACHE).then((cache) => cache.put(request, copy)).catch(() => undefined);
      }
      return response;
    }).catch(() => caches.match("./index.html").then((fallback) => fallback ?? Response.error()))),
  );
});
