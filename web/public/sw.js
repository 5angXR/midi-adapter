const CACHE_NAME = "midi-adapter-pwa-v0.3.4";
const PRECACHE_URLS = ["./", "./index.html", "./adapter_wasm.wasm", "./manifest.webmanifest", "./icon.svg"];

self.addEventListener("install", (evt) => {
  evt.waitUntil(
    fetch("./precache-manifest.json", { cache: "no-cache" })
      .then((resp) => (resp.ok ? resp.json() : null))
      .then((data) => {
        const extra =
          data !== null && typeof data === "object" && Array.isArray(data.urls)
            ? data.urls.filter((item) => typeof item === "string")
            : [];
        return Array.from(new Set([...PRECACHE_URLS, ...extra]));
      })
      .catch(() => PRECACHE_URLS)
      .then((urls) => caches.open(CACHE_NAME).then((cache) => cache.addAll(urls)))
      .then(() => self.skipWaiting()),
  );
});

self.addEventListener("activate", (evt) => {
  evt.waitUntil(
    caches
      .keys()
      .then((keys) =>
        Promise.all(keys.filter((key) => key !== CACHE_NAME).map((key) => caches.delete(key))),
      )
      .then(() => self.clients.claim()),
  );
});

self.addEventListener("fetch", (evt) => {
  const req = evt.request;
  if (req.method !== "GET") {
    return;
  }
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) {
    return;
  }
  evt.respondWith(
    fetch(req)
      .then((resp) => {
        if (resp.ok) {
          const copy = resp.clone();
          void caches.open(CACHE_NAME).then((cache) => cache.put(req, copy));
        }
        return resp;
      })
      .catch(() =>
        caches.match(req).then((hit) => {
          if (hit !== undefined) {
            return hit;
          }
          return caches.match("./index.html");
        }),
      ),
  );
});
