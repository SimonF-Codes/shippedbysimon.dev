// Copyright (c) 2026 Simon Fridlyand. All rights reserved. Proprietary; see LICENSE.
// SPDX-License-Identifier: LicenseRef-Proprietary
//
// Client view: the admin browses the real pages as someone else would see them.
//
// It's started on /account/ (gate-client.js startView) and lives in this tab only, in
// sessionStorage. While it's on, every place that asks "who is this?" asks here first:
//   gate-client.js  sealed files are fetched with the view's own session, which the gate limits to
//                   that person's demos (gate/src/worker.js /view); the admin's session isn't used
//   auth.js         answers as that person, and everything that writes throws
//   private.js, demo-keys.js, terms.ts and the pages  leave the admin's kept keys alone
// The admin's own sign-in, keys and session stay as they are for "Back to my view" and other tabs.
// The bar on every page is src/components/ClientViewBar.astro; the museum has its own.

const KEY = 'client-view';

// { as, label, email, signedIn, landing, token, scope, demos, expires } or null.
// It stays on after `expires` (the gate is asked again then), so a view never turns into the
// admin's own by itself.
export function view() {
  try {
    const v = JSON.parse(sessionStorage.getItem(KEY) || 'null');
    return v && typeof v.as === 'string' ? v : null;
  } catch {
    return null;
  }
}

const KINDS = {
  'signed-out': { label: 'someone who isn’t signed in', signedIn: false },
  'share-landing': { label: 'someone who just opened a share link', signedIn: false, landing: true },
  'no-access': { label: 'someone signed in with nothing shared', signedIn: true },
};
const NOBODY = 'visitor@example.com'; // stands in for a kind of visitor's address

// How a view is named on the page. `demoName` is only for share:/demo: views.
export function describe(as, demoName = '') {
  if (KINDS[as]) return { landing: false, ...KINDS[as], email: KINDS[as].signedIn ? NOBODY : '' };
  if (/^(share|demo):/.test(as)) return { label: `someone who signed in through a share link${demoName ? ` (${demoName})` : ''}`, signedIn: true, landing: false, email: NOBODY };
  return { label: as, signedIn: true, landing: false, email: as };
}

export const setView = (v) => sessionStorage.setItem(KEY, JSON.stringify(v));
export const clearView = () => sessionStorage.removeItem(KEY);

// The view keeps the demo keys it opens apart from the admin's.
export const demoKeysDb = () => (view() ? 'demo-keys-view' : 'demo-keys');

export class ReadOnly extends Error {
  constructor() {
    super('read-only');
    this.name = 'ReadOnly';
  }
}
// First line of anything that changes something.
export function notWhileViewing() {
  if (view()) throw new ReadOnly();
}
