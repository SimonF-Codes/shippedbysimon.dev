// Google sign-in and email invites (see src/data/firebase.ts for the setup).
//
// Who can read what is decided by the Firestore security rules (site-data/firebase/), not here:
//   secrets/admin        { key }                       the admin key; only the admin's own Google
//                                                      sign-in can read or write it
//   grants/{email}       { demos: { id: {name, password} } }   readable by that verified address
//                                                      and the admin; only the admin writes it
// So nothing here decides who is the admin: an account that can read secrets/admin is the admin.
// Demo passwords keep working without any of this.

import { firebaseConfig } from '../data/firebase';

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
export const maybeSignedIn = () => enabled() && localStorage.getItem(HINT) === '1';

export async function user() {
  const s = await init();
  return s?.auth.currentUser ?? null;
}

export async function signInWithGoogle() {
  const { a, auth } = await init();
  const provider = new a.GoogleAuthProvider();
  provider.setCustomParameters({ prompt: 'select_account' });
  return (await a.signInWithPopup(auth, provider, a.browserPopupRedirectResolver)).user;
}

// The address is kept on this device only so the link can finish here without asking again.
const EMAIL_KEY = 'signin-email';
const linkSettings = () => ({ url: `${location.origin}/account/`, handleCodeInApp: true });

export async function emailMeALink(email) {
  const { a, auth } = await init();
  await a.sendSignInLinkToEmail(auth, email, linkSettings());
  localStorage.setItem(EMAIL_KEY, email);
}

// On /account/ after following an emailed link. Returns 'signed-in', 'need-email' or null.
export async function finishEmailLink(email) {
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
  const s = await init();
  if (s?.auth.currentUser) await s.a.signOut(s.auth);
}

const denied = (e) => e?.code === 'permission-denied';

// The admin key, null if it isn't saved yet, or false if this account isn't the admin.
export async function adminKey() {
  const { f, db } = await init();
  try {
    const snap = await f.getDoc(f.doc(db, 'secrets', 'admin'));
    return snap.exists() ? String(snap.data().key || '') || null : null;
  } catch (e) {
    if (denied(e)) return false;
    throw e;
  }
}

export async function saveAdminKey(key) {
  const { f, db } = await init();
  await f.setDoc(f.doc(db, 'secrets', 'admin'), { key, saved: f.serverTimestamp() });
}

// The admin's display settings (src/scripts/admin-view.js): the object, null if none saved yet,
// or false if this account isn't the admin.
export async function readSettings() {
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
  const { f, db } = await init();
  await f.setDoc(f.doc(db, 'settings', 'admin'), { hideHidden: settings.hideHidden, hidden: settings.hidden, updated: f.serverTimestamp() });
}

const addressId = (email) => String(email).trim().toLowerCase();

// What's been shared with the signed-in address: [{ id, name, password }].
export async function myDemos() {
  const { f, db, auth } = await init();
  const email = auth.currentUser?.email;
  if (!email || !auth.currentUser.emailVerified) return [];
  try {
    const snap = await f.getDoc(f.doc(db, 'grants', addressId(email)));
    const demos = snap.exists() ? snap.data().demos || {} : {};
    return Object.entries(demos).map(([id, d]) => ({ id, name: d.name || id, password: d.password }));
  } catch (e) {
    if (denied(e)) return [];
    throw e;
  }
}

// Admin only (the rules enforce it).
export async function invites() {
  const { f, db } = await init();
  const snap = await f.getDocs(f.collection(db, 'grants'));
  return snap.docs.map((d) => ({ email: d.id, demos: Object.entries(d.data().demos || {}).map(([id, x]) => ({ id, name: x.name || id })) }));
}

// Shares the chosen demos with an address (adding to what it has) and emails it a sign-in link.
export async function invite(email, demos) {
  const s = await init();
  const id = addressId(email);
  const ref = s.f.doc(s.db, 'grants', id);
  const now = await s.f.getDoc(ref);
  const merged = { ...(now.exists() ? now.data().demos || {} : {}) };
  for (const d of demos) merged[d.id] = { name: d.name, password: d.password };
  await s.f.setDoc(ref, { demos: merged, updated: s.f.serverTimestamp() });
  await s.a.sendSignInLinkToEmail(s.auth, id, linkSettings());
}

export async function removeInvite(email) {
  const { f, db } = await init();
  await f.deleteDoc(f.doc(db, 'grants', addressId(email)));
}

// Unlocks this device from the signed-in account, for pages that open without the key after a
// new deploy. Returns 'admin', 'invited' or null. `wanted` is a demo id to prefer for a visitor.
export async function unlockFromAccount(wanted = '') {
  if (!maybeSignedIn()) return null;
  try {
    if (!(await user())) return null;
    const key = await adminKey();
    if (key) {
      const [{ openAllDemos }, { unlock }] = await Promise.all([import('./demo-keys.js'), import('./private.js')]);
      await openAllDemos(key).catch(() => {});
      await unlock(key).catch(() => {});
      return 'admin'; // the caller's own check (saved keys) shows whether the key still opens things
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

// Returns the link to send. `demo` is { id, name, password, expires } from openAllDemos().
export async function makeShareLink(demo) {
  const { f, db } = await init();
  const id = hexOf(crypto.getRandomValues(new Uint8Array(6)));
  const secret = b64url(crypto.getRandomValues(new Uint8Array(24)));
  const secretHash = hexOf(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(secret)));
  await f.setDoc(f.doc(db, 'shareLinks', id), {
    demo: demo.id,
    name: demo.name,
    password: demo.password,
    expires: demo.expires || '',
    secretHash,
    active: true,
    created: f.serverTimestamp(),
  });
  return `${location.origin}/demos/#share=${id}.${secret}`;
}

export async function setShareLinkActive(id, active) {
  const { f, db } = await init();
  await f.updateDoc(f.doc(db, 'shareLinks', id), { active, updated: f.serverTimestamp() });
}
