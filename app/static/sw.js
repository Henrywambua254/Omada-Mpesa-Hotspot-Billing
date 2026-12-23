/* {{BRAND}} service worker: customer notifications (with shown/clicked tracking) and owner alerts */
self.addEventListener('install', function () { self.skipWaiting(); });
self.addEventListener('activate', function (e) { e.waitUntil(self.clients.claim()); });
self.addEventListener('fetch', function () {});
function ack(d, ev) {
  if (!d || !d.nid) return Promise.resolve();
  return fetch('/api/notify/ack', { method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ nid: d.nid, k: d.k, ev: ev }) }).catch(function () {});
}
self.addEventListener('push', function (e) {
  var d = {};
  try { d = e.data ? e.data.json() : {}; } catch (_) { d = { body: e.data ? e.data.text() : '' }; }
  var opts = { body: d.body || d.message || d.text || '', icon: '/icon-192.png', badge: '/badge-96.png',
               data: { url: d.url || d.link || '/', nid: d.nid || 0, k: d.k || '' } };
  if (d.tag) { opts.tag = d.tag; opts.renotify = true; }
  e.waitUntil(Promise.all([self.registration.showNotification(d.title || '{{BRAND}}', opts), ack(d, 'shown')]));
});
self.addEventListener('notificationclick', function (e) {
  e.notification.close();
  var data = e.notification.data || {};
  var url = new URL(data.url || '/', self.location.origin).href;
  var want = new URL(url);
  e.waitUntil(Promise.all([ack(data, 'clicked'), self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then(function (list) {
    for (var i = 0; i < list.length; i++) {
      var c = list[i];
      if (new URL(c.url).pathname === want.pathname && 'focus' in c) {
        return (c.navigate ? c.navigate(url).catch(function () { return c; }) : Promise.resolve(c)).then(function (w) { return (w || c).focus(); });
      }
    }
    return self.clients.openWindow(url);
  })]));
});
