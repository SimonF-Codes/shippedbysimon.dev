// The private side of the Project page and the boards, shared by both pages.
//
// One key: the admin demo key opens the private project list (public/_private/projects/, sealed
// by scripts/encrypt-projects.mjs), the GitHub token kept on this device (sealed under it, see
// store/vault.js), and the sealed museum. Only non-extractable keys are kept, in IndexedDB, each
// with the salt it belongs to, so the next deploy (new salts) asks for the key again. Lock
// forgets them all.

import { tokenVault, idbKV } from './store/vault.js';
import { sealedFetch, sealedUrl, forgetSession } from './gate-client.js';
import { view } from './client-view.js';

const MANIFEST = sealedUrl('projects', 'manifest.json', '/_private/projects/manifest.json');
const enc = new TextEncoder();
const dec = new TextDecoder();
const fromB64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

const keys = idbKV('project-keys');
const museumKeys = idbKV('museum-keys'); // the museum's own store (its src/session.js)
export const vault = tokenVault(idbKV('site-vault'));

let manifest = null;
async function loadManifest() {
  if (manifest) return manifest;
  const r = await sealedFetch(MANIFEST);
  if (!r.ok) throw new Error('missing');
  return (manifest = await r.json());
}

async function derive(password, salt, iterations) {
  const base = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations }, base, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
}
const openList = async (m, key) => JSON.parse(dec.decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: fromB64(m.iv) }, key, fromB64(m.data)))).projects;

// The private list if this device unlocked it with this deploy, else null.
export async function savedProjects() {
  if (view()) return null; // no one but the admin has these
  try {
    const m = await loadManifest();
    const saved = await keys.get('projects');
    if (!saved || saved.salt !== m.salt) return null;
    return await openList(m, saved.key);
  } catch {
    return null;
  }
}

// Throws on a wrong key. Also unlocks the device's token and, for a museum project, the museum.
export async function unlock(password, onStep = () => {}) {
  const m = await loadManifest();
  const key = await derive(password, fromB64(m.salt), m.iterations);
  const projects = await openList(m, key); // throws if wrong
  await keys.set('projects', { salt: m.salt, key });
  onStep('token');
  await vault.unlock(password);
  for (const p of projects.filter((x) => x.museum && x.url)) {
    onStep('museum');
    await openMuseum(p.url, password).catch(() => {});
  }
  return projects;
}

// The museum keeps a derived key per sealed file (museum and admin layer), keyed by salt.
async function openMuseum(url, password) {
  for (const [slot, file] of [['museum', 'museum.sealed.json'], ['admin', 'admin.sealed.json']]) {
    const r = await sealedFetch(sealedUrl('museum', file, url + file));
    if (!r.ok) continue;
    const sealed = await r.json();
    const key = await derive(password, fromB64(sealed.salt), sealed.iter);
    await crypto.subtle.decrypt({ name: 'AES-GCM', iv: fromB64(sealed.iv) }, key, fromB64(sealed.ct)); // check it opens
    await museumKeys.set(slot, { salt: sealed.salt, key });
  }
}

export async function lock() {
  if (view()) return; // the admin's own keys stay
  manifest = null;
  await Promise.all([keys.del('projects'), museumKeys.del('museum'), museumKeys.del('admin'), vault.lock(), forgetSession()]).catch(() => {});
}
