/* Chantio — service worker : reçoit les notifications push (horaire, etc.) même quand l'app est fermée.
   À téléverser sur GitHub à côté de index.html (même dossier). */
self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", e => e.waitUntil(self.clients.claim()));

self.addEventListener("push", e => {
  let d = {};
  try { d = e.data ? e.data.json() : {}; } catch (_) { d = { body: e.data ? e.data.text() : "" }; }
  const title = d.title || d.body || "Nouvel avis";
  e.waitUntil(self.registration.showNotification(title, {
    body: d.title ? (d.body || "") : "",
    icon: "icon-192.png",
    badge: "icon-192.png",
    tag: d.tag || "chantio",
    renotify: true,
    data: { url: d.url || "./#horaire" }
  }));
});

self.addEventListener("notificationclick", e => {
  e.notification.close();
  const url = new URL(e.notification.data?.url || "./", self.registration.scope).href;
  e.waitUntil((async () => {
    const all = await self.clients.matchAll({ type: "window", includeUncontrolled: true });
    for (const c of all) {
      if (c.url.startsWith(self.registration.scope)) { await c.focus(); try { await c.navigate(url); } catch (_) {} return; }
    }
    await self.clients.openWindow(url);
  })());
});
