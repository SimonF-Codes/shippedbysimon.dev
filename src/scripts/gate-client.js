// Copyright (c) 2026 Simon Fridlyand. All rights reserved. Proprietary; see LICENSE.
// SPDX-License-Identifier: LicenseRef-Proprietary
//
// The browser side of the gate (gate/src/worker.js): where sealed files come from, and the
// signed-in session that lets the gate hand them out.
//
// With PUBLIC_GATE_URL set, every sealed file (demos, the private project list, the museum's
// data) is fetched from the gate. The gate wants a session, which it gives a signed-in account:
// this page sends the Firebase ID token (src/scripts/auth.js) and the terms acceptance
// (src/scripts/terms.ts), the gate checks who it is and what's shared with them, logs it, and
// answers with a session token. The token is kept in IndexedDB ("site-gate"), where the museum's
// pages read it too (design-museum viewer/src/gate.js), and Lock forgets it.
//
// Without PUBLIC_GATE_URL the sealed files are read from this site, as before the gate.

import { idbKV } from './store/vault.js';
import { forGate } from './terms';

export const GATE = String(import.meta.env.PUBLIC_GATE_URL || '').replace(/\/$/, '');
const store = () => (typeof indexedDB === 'undefined' ? null : idbKV('site-gate'));
let session = null; // { token, scope, demos, email, expires }

export class GateRefused extends Error {
  constructor(reason, retryAfter = 0) {
    super(reason);
    this.reason = reason; // 'signed-out' | 'not-invited' | 'bad-share-link' | 'terms' | 'limited' | 'down'
    this.retryAfter = retryAfter;
  }
}

// Where a sealed file lives: bundle is 'demos', 'projects' or 'museum'.
export const sealedUrl = (bundle, path, local) => (GATE ? `${GATE}/b/${bundle}/${path}` : local);

async function current() {
  if (!session) session = (await store()?.get('session').catch(() => null)) || null;
  if (session && session.expires < Date.now() / 1000 + 30) session = null;
  return session;
}

// Asks the gate for a session for the account signed in on this device. Throws GateRefused.
export async function openSession() {
  if (!GATE) return null;
  const auth = await import('./auth.js');
  if (!auth.maybeSignedIn()) throw new GateRefused('signed-out'); // never loads Firebase for visitors
  const u = await auth.user().catch(() => null);
  if (!u) throw new GateRefused('signed-out');
  const terms = forGate();
  if (!terms) throw new GateRefused('terms');
  let res;
  try {
    res = await fetch(`${GATE}/session`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ idToken: await u.getIdToken(), terms, share: shareLink() || undefined }),
    });
  } catch {
    throw new GateRefused('down');
  }
  if (res.status === 429) throw new GateRefused('limited', Number(res.headers.get('Retry-After')) || 900);
  if (res.status === 428) throw new GateRefused('terms');
  if (res.status === 401) throw new GateRefused('signed-out');
  if (res.status === 403) throw new GateRefused((await res.json().catch(() => ({}))).error === 'bad-share-link' ? 'bad-share-link' : 'not-invited');
  if (!res.ok) throw new GateRefused('down');
  session = await res.json();
  await store()?.set('session', session).catch(() => {});
  holdShareLink(''); // used: it's in this account's grant now
  return session;
}

// A share link (/demos/#share=<id>.<secret>, made on /account/) is held for this tab only, from
// the moment it's opened until the gate has used it at sign-in. It never leaves this browser
// except in that one request to the gate.
const SHARE = 'share-link';
export function holdShareLink(code) {
  try {
    if (code) sessionStorage.setItem(SHARE, code);
    else sessionStorage.removeItem(SHARE);
  } catch {}
}
export function shareLink() {
  try {
    return sessionStorage.getItem(SHARE) || '';
  } catch {
    return '';
  }
}
export function takeShareLinkFromUrl() {
  const m = /(?:^#|&)share=([a-z0-9]{8,32}\.[A-Za-z0-9_-]{20,64})/.exec(location.hash);
  if (!m) return '';
  holdShareLink(m[1]);
  history.replaceState(null, '', location.pathname); // keep it out of the address bar and history
  return m[1];
}

export async function gateSession() {
  return (await current()) || (await openSession());
}

// fetch() for a sealed file: from the gate with the session (asking for one, or a fresh one
// once, when needed), or from this site without the gate.
export async function sealedFetch(url) {
  if (!GATE || !url.startsWith(GATE)) return fetch(url, { cache: 'no-cache' });
  let s = await gateSession();
  let res = await fetch(url, { cache: 'no-cache', headers: { Authorization: `Bearer ${s.token}` } });
  if (res.status === 401) {
    session = null;
    await store()?.del('session').catch(() => {});
    s = await openSession();
    res = await fetch(url, { cache: 'no-cache', headers: { Authorization: `Bearer ${s.token}` } });
  }
  return res;
}

// The admin's view of the gate's log, newest first.
export async function accessLog(limit = 200) {
  const res = await sealedFetch(`${GATE}/log?limit=${limit}`);
  if (!res.ok) throw new Error('log');
  return res.json();
}

export async function forgetSession() {
  session = null;
  await store()?.del('session').catch(() => {});
}

// What to tell someone the gate turned away.
export function refusalText(e) {
  const r = e instanceof GateRefused ? e.reason : 'down';
  if (r === 'signed-out') return 'Sign in to open this.';
  if (r === 'bad-share-link') return 'This share link isn’t working any more. Ask the person who sent it for a new one.';
  if (r === 'not-invited') return 'Nothing here is shared with this account. If you were invited, sign in with the address the invite went to.';
  if (r === 'terms') return 'Tick the box to accept the Terms of Access first.';
  if (r === 'limited') return `Too many tries. Try again in ${Math.ceil(e.retryAfter / 60)} minutes.`;
  return 'This can’t be reached right now. Try again in a moment.';
}
