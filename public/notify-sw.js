// Copyright (c) 2026 Simon Fridlyand. All rights reserved. Proprietary; see LICENSE.
// SPDX-License-Identifier: LicenseRef-Proprietary
//
// Shows the admin's "new demo request" notification on devices where that's turned on
// (/dashboard/). The push that wakes it is empty (gate/src/push.js), so it can only say that
// something came in. It handles nothing else: no page loads or requests go through it.
self.addEventListener('push', (event) => {
  event.waitUntil(
    self.registration.showNotification('New demo request', {
      body: 'Someone asked for a demo. Open your dashboard to answer.',
      icon: '/apple-touch-icon.png',
      tag: 'demo-request', // a second one replaces the first instead of piling up ...
      renotify: true, // ... and still makes a sound
    }),
  );
});

self.addEventListener('notificationclick', (event) => {
  event.notification.close();
  event.waitUntil(
    (async () => {
      const open = (await self.clients.matchAll({ type: 'window' })).find((c) => new URL(c.url).pathname === '/dashboard/');
      if (open) {
        await open.focus();
        return open.navigate(open.url);
      }
      return self.clients.openWindow('/dashboard/');
    })(),
  );
});
