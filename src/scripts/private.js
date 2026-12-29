// Copyright (c) 2026 Simon Fridlyand. All rights reserved. Proprietary; see LICENSE.
// SPDX-License-Identifier: LicenseRef-Proprietary
//
// The private side of the Project page and the boards, shared by both pages.
//
// The admin's own Google sign-in gets two keys from the gate (auth.js adminKeys). One is new with
// every deploy and opens the private project list (public/_private/projects/, sealed by
// scripts/encrypt-projects.mjs) and the sealed museum. The other stays the same and seals the
// GitHub token kept on this device (store/vault.js). Only non-extractable keys are kept, in
// IndexedDB, each with the salt it belongs to, so after a deploy the device asks the gate again.
// Lock forgets them all.

import { tokenVault, idbKV } from './store/vault.js';
import { sealedFetch, sealedUrl, forgetSession } from './gate-client.js';
import { view } from './client-view.js';
import { oldAdminKey } from './auth.js';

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

// `keys` is from auth.js adminKeys(). Throws if it doesn't open the list. Also unlocks the device's
// token and, for a museum project, the museum.
export async function unlock(adminKeys, onStep = () => {}) {
  const m = await loadManifest();
  const key = await derive(adminKeys.admin, fromB64(m.salt), m.iterations);
  const projects = await openList(m, key); // throws if wrong
  await keys.set('projects', { salt: m.salt, key });
  onStep('token');
  await openVault(adminKeys.vault).catch(() => {});
  for (const p of projects.filter((x) => x.museum && x.url)) {
    onStep('museum');
    await openMuseum(p.url, adminKeys.admin).catch(() => {});
  }
  return projects;
}

// A device from before Dec 30, 2026 has its GitHub token sealed under the old admin key. It's moved to
// the new one here, once. Only when nothing can open it any more is it dropped, and the board asks
// for the token again.
async function openVault(vaultKey) {
  if (await vault.unlock(vaultKey)) return;
  if (await vault.move(vaultKey)) return; // still unlocked with the old key
  const old = await oldAdminKey(); // throws when the database can't be read: tried again next time
  if (old && (await vault.unlock(old)) && (await vault.move(vaultKey))) return;
  await vault.clearToken();
  await vault.unlock(vaultKey);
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
