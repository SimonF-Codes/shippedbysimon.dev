// Copyright (c) 2026 Simon Fridlyand. All rights reserved. Proprietary; see LICENSE.
// SPDX-License-Identifier: LicenseRef-Proprietary
//
// Google sign-in and email invites (see src/data/firebase.ts for the setup).
//
// Who may do what is decided on two servers, not here: the gate (gate/src/worker.js) and the
// Firestore security rules (site-data/firebase/).
//   settings/admin       the admin's display settings; only the admin's own Google sign-in can
//                        read it, so being refused it means "not the admin"
//   grants/{email}       { demos: { id: { name, via } } }   what an address can open; readable by
//                        that verified address and the admin
//   the gate's /keys     what opens the sealed files: this deploy's key for the admin, a demo's
//                        own key for someone it's shared with
// There are no passwords, and nothing here decides who is the admin.
//
// While the admin has a client view on (client-view.js), user(), maybeSignedIn(), adminKeys(),
// readSettings() and myDemos() answer as the person being viewed, and whatever writes throws.

import { firebaseConfig } from '../data/firebase';
import { view, clearView, notWhileViewing } from './client-view.js';
import { GATE, ownFetch, sealedFetch } from './gate-client.js';

let ready = null;
async function init() {
  if (!firebaseConfig) return null;
  ready ??= (async () => {
    const [{ initializeApp }, a, f] = await Promise.all([import('firebase/app'), import('firebase/auth'), import('firebase/firestore/lite')]);
    const app = initializeApp(firebaseConfig);
    // Stays signed in on this device (IndexedDB) until Sign out.
    const auth = a.initializeAuth(app, { persistence: [a.indexedDBLocalPersistence, a.browserLocalPersistence] });
    const db = f.getFirestore(app);
    await auth.authStateReady();
    a.onAuthStateChanged(auth, (u) => (u ? localStorage.setItem(HINT, '1') : localStorage.removeItem(HINT)));
    return { a, f, auth, db };
  })();
  return ready;
}

export const enabled = () => Boolean(firebaseConfig);

// A hint (no secret) that this device has signed in, so other pages only load Firebase for
// people who use it; everyone else never downloads it.
const HINT = 'account-signed-in';
export const signedInHere = () => enabled() && localStorage.getItem(HINT) === '1';
export const maybeSignedIn = () => (view() ? view().signedIn : signedInHere());

export async function user() {
  const v = view();
  if (v) return v.signedIn ? { email: v.email, emailVerified: true } : null;
  return ownUser();
}

// The account really signed in on this device, client view or not.
export async function ownUser() {
  const s = await init();
  return s?.auth.currentUser ?? null;
}

export async function signInWithGoogle() {
  notWhileViewing();
  const { a, auth } = await init();
  const provider = new a.GoogleAuthProvider();
  provider.setCustomParameters({ prompt: 'select_account' });
  return (await a.signInWithPopup(auth, provider, a.browserPopupRedirectResolver)).user;
}

// The address is kept on this device only so the link can finish here without asking again.
const EMAIL_KEY = 'signin-email';
const linkSettings = (next = '') => ({ url: `${location.origin}/account/${next ? `?next=${next}` : ''}`, handleCodeInApp: true });

// `next` is a page of this site to go on to after signing in (src/pages/account.astro checks it).
export async function emailMeALink(email, next = '') {
  notWhileViewing();
  const { a, auth } = await init();
  await a.sendSignInLinkToEmail(auth, email, linkSettings(next));
  localStorage.setItem(EMAIL_KEY, email);
}

// On /account/ after following an emailed link. Returns 'signed-in', 'need-email' or null.
export async function finishEmailLink(email) {
  if (view()) return null;
  const s = await init();
  if (!s || !s.a.isSignInWithEmailLink(s.auth, location.href)) return null;
  const address = email || localStorage.getItem(EMAIL_KEY);
  if (!address) return 'need-email';
  await s.a.signInWithEmailLink(s.auth, address, location.href);
  localStorage.removeItem(EMAIL_KEY);
  history.replaceState(null, '', location.pathname);
  return 'signed-in';
}

export async function signOut() {
  notWhileViewing();
  const s = await init();
  if (s?.auth.currentUser) await s.a.signOut(s.auth);
}

const denied = (e) => e?.code === 'permission-denied';

// What the gate gives the admin's own sign-in: { admin, vault }, this deploy's key and the one for
// the GitHub token kept on each device. Null for anyone else. Throws GateRefused (gate-client.js)
// when the gate can't be asked.
export async function adminKeys() {
  return view() ? null : ownAdminKeys();
}

async function ownAdminKeys() {
  if (!GATE || (await ownSettings()) === false) return null; // the database says it's not the admin
  const res = await ownFetch(`${GATE}/keys`);
  if (!res.ok) throw new Error('keys');
  const keys = await res.json();
  return keys.admin ? keys : null;
}

// The admin key from before Dec 30, 2026, when there was one, for moving a device's GitHub token off
// it (private.js). '' once it's been deleted from the database.
export async function oldAdminKey() {
  const { f, db } = await init();
  const snap = await f.getDoc(f.doc(db, 'secrets', 'admin'));
  return snap.exists() ? String(snap.data().key || '') : '';
}

// The admin's display settings (src/scripts/admin-view.js): the object, null if none saved yet,
// or false if this account isn't the admin.
export async function readSettings() {
  return view() ? false : ownSettings();
}

async function ownSettings() {
  const { f, db } = await init();
  try {
    const snap = await f.getDoc(f.doc(db, 'settings', 'admin'));
    return snap.exists() ? snap.data() : null;
  } catch (e) {
    if (denied(e)) return false;
    throw e;
  }
}

export async function writeSettings(settings) {
  notWhileViewing();
  const { f, db } = await init();
  await f.setDoc(f.doc(db, 'settings', 'admin'), { hideHidden: settings.hideHidden, hidden: settings.hidden, updated: f.serverTimestamp() });
}

const addressId = (email) => String(email).trim().toLowerCase();

// What's been shared with the signed-in address, with each demo's key: [{ id, name, password }].
export async function myDemos() {
  if (view()) return viewedDemos(view());
  const { f, db, auth } = await init();
  const email = auth.currentUser?.email;
  if (!email || !auth.currentUser.emailVerified) return [];
  try {
    const snap = await f.getDoc(f.doc(db, 'grants', addressId(email)));
    return await withKeys(demosIn(snap));
  } catch (e) {
    if (denied(e)) return [];
    throw e;
  }
}
const demosIn = (snap) => Object.entries((snap.exists() && snap.data().demos) || {}).map(([id, d]) => ({ id, name: d.name || id }));

// Adds each demo's key from the gate, which leaves out any this person can't open (any more).
async function withKeys(demos) {
  if (!demos.length || !GATE) return [];
  const res = await sealedFetch(`${GATE}/keys`);
  if (!res.ok) throw new Error('keys');
  const keys = (await res.json()).demos || {};
  return demos.filter((d) => keys[d.id]).map((d) => ({ ...d, password: keys[d.id] }));
}

// Client view: what's shared with the person being viewed, read with the admin's own sign-in from
// the same place they'd read it. The keys come from the view's session, so they're exactly theirs.
async function viewedDemos(v) {
  const { f, db, auth } = await init();
  try {
    if (!auth.currentUser) throw { code: 'permission-denied' };
    const [, kind, id] = /^(share|demo):(.+)$/.exec(v.as) || [];
    if (kind === 'share') {
      const link = (await f.getDoc(f.doc(db, 'shareLinks', id))).data();
      return withKeys(link ? [{ id: link.demo, name: link.name || link.demo }] : []);
    }
    if (kind === 'demo') {
      const [keys, { listAllDemos }] = [await ownAdminKeys(), await import('./demo-keys.js')];
      return withKeys(keys ? (await listAllDemos(keys.admin)).filter((d) => d.id === id) : []);
    }
    return v.as.includes('@') ? await withKeys(demosIn(await f.getDoc(f.doc(db, 'grants', v.as)))) : [];
  } catch (e) {
    if (!denied(e)) throw e;
    // The admin signed out in another tab, so there's no one left to do the viewing.
    clearView();
    location.assign('/account/');
    return [];
  }
}

// Admin only (the rules enforce it).
export async function invites() {
  const { f, db } = await init();
  const snap = await f.getDocs(f.collection(db, 'grants'));
  return snap.docs.map((d) => ({ email: d.id, demos: Object.entries(d.data().demos || {}).map(([id, x]) => ({ id, name: x.name || id })) }));
}

// Emails someone a sign-in link, after the gate has shared a demo with them (/dashboard/).
export async function emailThemALink(email) {
  notWhileViewing();
  const { a, auth } = await init();
  await a.sendSignInLinkToEmail(auth, addressId(email), linkSettings());
}

// Unlocks this device from the signed-in account, for pages that open by themselves after a
// new deploy. Returns 'admin', 'invited' or null. `wanted` is a demo id to prefer for a visitor.
export async function unlockFromAccount(wanted = '') {
  if (!maybeSignedIn()) return null;
  try {
    if (!(await user())) return null;
    const keys = await adminKeys();
    if (keys) {
      const [{ openAllDemos }, { unlock }] = await Promise.all([import('./demo-keys.js'), import('./private.js')]);
      await openAllDemos(keys.admin).catch(() => {});
      await unlock(keys).catch(() => {});
      return 'admin'; // the caller's own check (kept keys) shows what opened
    }
    const mine = await myDemos();
    if (!mine.length) return null;
    const { openOneDemo } = await import('./demo-keys.js');
    for (const d of [...mine].sort((x, y) => Number(y.id === wanted) - Number(x.id === wanted))) {
      if (await openOneDemo(d.id, d.password)) return 'invited';
    }
    return null;
  } catch {
    return null;
  }
}

// ---------- share links (admin only; the rules and the gate enforce it) ----------
// A share link opens one demo for anyone who signs in with it. Firestore keeps only a hash of
// its secret (shareLinks/{id}), so the link itself exists only in the admin's browser when it's
// made and wherever the admin sends it. The gate checks it at sign-in and adds the demo to that
// person's own grant, so each person shows in the invite list and can be removed alone.

const b64url = (bytes) => btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const hexOf = (buf) => [...new Uint8Array(buf)].map((x) => x.toString(16).padStart(2, '0')).join('');

export async function shareLinks() {
  const { f, db } = await init();
  const snap = await f.getDocs(f.collection(db, 'shareLinks'));
  return snap.docs.map((d) => ({ id: d.id, demo: d.data().demo, name: d.data().name, active: d.data().active === true, expires: d.data().expires || '' }));
}

// Returns the link to send. `demo` is { id, name, expires } from openAllDemos().
export async function makeShareLink(demo) {
  notWhileViewing();
  const { f, db } = await init();
  const id = hexOf(crypto.getRandomValues(new Uint8Array(6)));
  const secret = b64url(crypto.getRandomValues(new Uint8Array(24)));
  const secretHash = hexOf(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(secret)));
  await f.setDoc(f.doc(db, 'shareLinks', id), {
    demo: demo.id,
    name: demo.name,
    expires: demo.expires || '',
    secretHash,
    active: true,
    created: f.serverTimestamp(),
  });
  return `${location.origin}/demos/#share=${id}.${secret}`;
}

export async function setShareLinkActive(id, active) {
  notWhileViewing();
  const { f, db } = await init();
  await f.updateDoc(f.doc(db, 'shareLinks', id), { active, updated: f.serverTimestamp() });
}
