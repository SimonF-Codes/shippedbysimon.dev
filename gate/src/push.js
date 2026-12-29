// Copyright (c) 2026 Simon Fridlyand. All rights reserved. Proprietary; see LICENSE.
// SPDX-License-Identifier: LicenseRef-Proprietary
//
// Tells the admin's own devices that a demo request came in, with the browser's built-in web push
// (RFC 8030, RFC 8292). There's no other service or account: the gate makes its own key pair the
// first time and keeps it in Firestore (gateState/push, closed to every browser by the rules).
// The message itself is empty, so nothing about a request passes through Google's, Mozilla's,
// Microsoft's or Apple's push servers; public/notify-sw.js supplies the words.

const enc = new TextEncoder();
const b64url = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const HOSTS = /^(fcm\.googleapis\.com|([a-z0-9-]+\.)*push\.services\.mozilla\.com|([a-z0-9-]+\.)*notify\.windows\.com|([a-z0-9-]+\.)*push\.apple\.com)$/;
const ALG = { name: 'ECDSA', namedCurve: 'P-256' };

// Only the browsers' own push services may be called, whatever a page sends.
export function pushEndpoint(value) {
  try {
    const u = new URL(String(value));
    return u.protocol === 'https:' && !u.port && HOSTS.test(u.hostname) && u.href.length <= 1000 ? u.href : '';
  } catch {
    return '';
  }
}

export async function pushKeys(store) {
  const saved = await store.get('gateState', 'push');
  if (saved?.publicKey && saved.privateJwk) return saved;
  const pair = await crypto.subtle.generateKey(ALG, true, ['sign', 'verify']);
  const made = {
    publicKey: b64url(await crypto.subtle.exportKey('raw', pair.publicKey)),
    privateJwk: JSON.stringify(await crypto.subtle.exportKey('jwk', pair.privateKey)),
    created: new Date(),
  };
  await store.set('gateState', 'push', made);
  return made;
}

async function ticket(keys, endpoint, site) {
  const part = (o) => b64url(enc.encode(JSON.stringify(o)));
  const body = `${part({ typ: 'JWT', alg: 'ES256' })}.${part({ aud: new URL(endpoint).origin, exp: Math.floor(Date.now() / 1000) + 12 * 3600, sub: site })}`;
  const key = await crypto.subtle.importKey('jwk', JSON.parse(keys.privateJwk), ALG, false, ['sign']);
  return `${body}.${b64url(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, enc.encode(body)))}`;
}

// Sends to every device that asked for it. A device its push service no longer knows is dropped.
// Returns how many were accepted.
export async function notifyAdmin(store, site) {
  const devices = await store.all('pushDevices');
  if (!devices.length) return 0;
  const keys = await pushKeys(store);
  const sent = await Promise.all(
    devices.map(async (d) => {
      const endpoint = pushEndpoint(d.endpoint);
      if (!endpoint) return false;
      const res = await fetch(endpoint, {
        method: 'POST',
        headers: { TTL: String(7 * 24 * 3600), Urgency: 'high', Authorization: `vapid t=${await ticket(keys, endpoint, site)}, k=${keys.publicKey}` },
      });
      if (res.status === 404 || res.status === 410) await store.del('pushDevices', d.id);
      else if (!res.ok) console.error('push', res.status);
      return res.ok;
    }).map((p) => p.catch((e) => (console.error('push', e && e.message), false))),
  );
  return sent.filter(Boolean).length;
}
