// Service worker: sprema ljusku aplikacije (stranica i ikone) da se brzo otvori.
// Sam chat ide preko WebSocketa i ne prolazi kroz ovdje, pa treba internet.
const CACHE = 'chat-v1';
const SHELL = ['/', '/manifest.webmanifest', '/icon-192.png', '/icon-512.png'];

self.addEventListener('install', function(e){
  e.waitUntil(caches.open(CACHE).then(function(c){ return c.addAll(SHELL); }));
  self.skipWaiting();
});

self.addEventListener('activate', function(e){
  e.waitUntil(
    caches.keys().then(function(keys){
      return Promise.all(keys.filter(function(k){ return k !== CACHE; }).map(function(k){ return caches.delete(k); }));
    }).then(function(){ return self.clients.claim(); })
  );
});

// Mreža ima prednost (uvijek najnovija verzija); ako nje nema, koristi se spremljena kopija.
self.addEventListener('fetch', function(e){
  const req = e.request;
  if(req.method !== 'GET') return;
  const url = new URL(req.url);
  if(url.origin !== location.origin) return;
  e.respondWith(
    fetch(req).then(function(res){
      if(res && res.ok){
        const copy = res.clone();
        caches.open(CACHE).then(function(c){ c.put(req, copy); });
      }
      return res;
    }).catch(function(){
      return caches.match(req).then(function(hit){
        return hit || (req.mode === 'navigate' ? caches.match('/') : Response.error());
      });
    })
  );
});
