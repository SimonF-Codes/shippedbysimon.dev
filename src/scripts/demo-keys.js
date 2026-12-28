// Opens the demos from outside the /demos/ page (the sign-in page uses it), leaving the same
// non-extractable keys in the same IndexedDB store the /demos/ page reads, so it opens unlocked.
// Keep this in step with the script in src/pages/demos.astro and scripts/encrypt-demos.mjs.

import { ownFetch, sealedFetch, sealedUrl } from './gate-client.js';
import { demoKeysDb } from './client-view.js';

const LOCAL = '/_private/demos/';
const file = (path) => sealedUrl('demos', path, LOCAL + path);
const enc = new TextEncoder();
const dec = new TextDecoder();
const fromB64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

function idb(mode, fn) {
  return new Promise((resolve, reject) => {
    const open = indexedDB.open(demoKeysDb(), 2);
    open.onupgradeneeded = () => {
      if (open.result.objectStoreNames.contains('keys')) open.result.deleteObjectStore('keys');
      open.result.createObjectStore('keys');
    };
    open.onerror = () => reject(open.error);
    open.onsuccess = () => {
      const req = fn(open.result.transaction('keys', mode).objectStore('keys'));
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    };
  });
}

let manifest = null;
export async function demosManifest() {
  if (manifest) return manifest;
  const res = await sealedFetch(file('manifest.json'));
  if (!res.ok) throw new Error('missing');
  return (manifest = await res.json());
}

async function derive(password, salt, iterations) {
  const base = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', salt: fromB64(salt), iterations, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
}
const open = (key, s) => crypto.subtle.decrypt({ name: 'AES-GCM', iv: fromB64(s.iv) }, key, fromB64(s.data));

// The admin key: checks it, keeps the key for /demos/, and returns every demo with its
// password (so invites can hand one on). Throws if the key is wrong.
export async function openAllDemos(adminKey) {
  const m = await demosManifest();
  const key = await derive(adminKey, m.admin.salt, m.iterations);
  const list = await adminList(m, key);
  await idb('readwrite', (s) => s.put({ kind: 'admin', key }, m.admin.salt));
  return list;
}

// The same list for a client view (auth.js), read with the admin's own session and keeping nothing.
export async function listAllDemos(adminKey) {
  const m = await (await ownFetch(file('manifest.json'))).json();
  return adminList(m, await derive(adminKey, m.admin.salt, m.iterations));
}

async function adminList(m, key) {
  const list = JSON.parse(dec.decode(await open(key, m.admin)));
  const today = new Date().toISOString().slice(0, 10);
  return list.demos
    .filter((d) => !d.expires || d.expires > today)
    .map(({ id, name, expires, password }) => ({ id, name, expires, password }));
}

// Just checks an admin key, keeping nothing.
export async function isAdminKey(adminKey) {
  try {
    const m = await demosManifest();
    await open(await derive(adminKey, m.admin.salt, m.iterations), m.admin);
    return true;
  } catch {
    return false;
  }
}

// One demo's own password: keeps that demo's key for /demos/ (and only that one, since /demos/
// shows a visitor one demo). Returns false if the demo is gone or the password doesn't open it.
export async function openOneDemo(id, password) {
  const m = await demosManifest();
  const gate = m.gates.find((g) => g.id === id);
  if (!gate) return false;
  try {
    const raw = new Uint8Array(await open(await derive(password, gate.salt, m.iterations), gate));
    const key = await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['decrypt']);
    raw.fill(0);
    await idb('readwrite', (s) => s.clear());
    await idb('readwrite', (s) => s.put({ kind: 'visitor', id, key }, gate.salt));
    return true;
  } catch {
    return false;
  }
}

export const forgetDemos = () => {
  manifest = null;
  return idb('readwrite', (s) => s.clear()).catch(() => {});
};
