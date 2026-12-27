/* 후추네 주문 페이지 서비스 워커
 * - 정적 자산(index.html · manifest.webmanifest · icons/*)만 네트워크 우선으로 캐시한다.
 * - 주문/리뷰 POST, 외부 도메인, admin.html, admin.js, data/, photos.json, products.json, reviews.json,
 *   photos/, 그 밖의 모든 동적 요청은 절대 가로채거나 캐시하지 않는다(네트워크 기본 처리).
 * - 새 배포가 바로 반영되도록 항상 네트워크를 먼저 시도하고, 실패할 때만 캐시로 폴백한다.
 */
var CACHE = 'huchune-pwa-v1';
var STATIC_ASSETS = [
  './',
  './index.html',
  './manifest.webmanifest',
  './icons/icon-192.png',
  './icons/icon-512.png',
  './icons/icon-maskable-512.png',
  './icons/apple-touch-icon.png'
];

self.addEventListener('install', function (event) {
  event.waitUntil(
    caches.open(CACHE)
      .then(function (cache) {
        return Promise.all(STATIC_ASSETS.map(function (u) {
          return fetch(new Request(u, { cache: 'reload' }))
            .then(function (res) {
              if (res && res.ok) return cache.put(u, res.clone());
            })
            .catch(function () {});
        }));
      })
      .then(function () { return self.skipWaiting(); })
  );
});

self.addEventListener('activate', function (event) {
  event.waitUntil(
    caches.keys()
      .then(function (keys) {
        return Promise.all(keys.map(function (k) {
          if (k !== CACHE) return caches.delete(k);
        }));
      })
      .then(function () { return self.clients.claim(); })
  );
});

/* 캐시하면 안 되는 요청인지 판별 */
function mustBypass(url) {
  if (url.origin !== self.location.origin) return true;
  var p = url.pathname;
  if (/\/(?:admin\.html|admin\.js|photos\.json|products\.json|reviews\.json)$/.test(p)) return true;
  if (/(?:^|\/)data\//.test(p)) return true;
  if (/(?:^|\/)photos\//.test(p)) return true;
  return false;
}

/* 허용된 정적 자산만 캐시 대상 (그 외에는 respondWith 자체를 하지 않는다) */
function isStaticAsset(url) {
  var p = url.pathname;
  if (/\/(?:index\.html)?$/.test(p)) return true; /* './' 또는 index.html */
  if (/\/manifest\.webmanifest$/.test(p)) return true;
  if (/\/icons\/[^/]+$/.test(p)) return true;
  return false;
}

self.addEventListener('fetch', function (event) {
  var req = event.request;
  if (!req || req.method !== 'GET') return; /* POST 등은 캐시·가로채기 금지 */
  var url;
  try { url = new URL(req.url); } catch (e) { return; }
  if (mustBypass(url)) return;
  if (!isStaticAsset(url)) return;

  event.respondWith(
    fetch(req)
      .then(function (res) {
        if (res && res.ok && res.type === 'basic') {
          var copy = res.clone();
          caches.open(CACHE).then(function (cache) { cache.put(req, copy); }).catch(function () {});
        }
        return res;
      })
      .catch(function (err) {
        return caches.match(req, { ignoreSearch: true }).then(function (cached) {
          if (cached) return cached;
          if (req.mode === 'navigate') {
            return caches.match('./index.html').then(function (fallback) {
              if (fallback) return fallback;
              throw err;
            });
          }
          throw err;
        });
      })
  );
});
