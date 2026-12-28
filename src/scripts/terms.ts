// Copyright (c) 2026 Simon Fridlyand. All rights reserved. Proprietary; see LICENSE.
// SPDX-License-Identifier: LicenseRef-Proprietary
//
// Click-to-agree for every lock screen (src/components/TermsAgree.astro).
// A password is only tried once the visitor has ticked the box. The acceptance
// (terms version, time, page) is kept in this browser's localStorage as the
// visitor's own record, and `forGate()` is what an unlock sends to the gate
// (gate/src/worker.js) so the server-side log records the version accepted too.
// A saved unlock only reopens by itself if the current terms version was accepted.
import { terms } from '../data/terms';
import { view } from './client-view.js';

export const TERMS_VERSION = terms.version;
const STORE = 'site-terms';

export type Acceptance = { v: string; at: string; page: string };

function readAll(): Acceptance[] {
  try {
    const list = JSON.parse(localStorage.getItem(STORE) || '[]');
    return Array.isArray(list) ? list.filter((a) => a && typeof a.v === 'string' && typeof a.at === 'string') : [];
  } catch {
    return [];
  }
}

const own = (): Acceptance | null => readAll().filter((a) => a.v === TERMS_VERSION).pop() ?? null;

/**
 * The latest acceptance of the current terms version in this browser, or null. In a client view
 * (client-view.js): someone signed in has accepted them to get there, anyone else hasn't yet.
 */
export function accepted(): Acceptance | null {
  const v = view();
  if (v) return v.signedIn ? { v: TERMS_VERSION, at: new Date().toISOString(), page: 'client-view' } : null;
  return own();
}

/** Note that the visitor accepted the current terms on this page. Keeps the last 20. */
export function recordAcceptance(page: string): Acceptance {
  const entry: Acceptance = { v: TERMS_VERSION, at: new Date().toISOString(), page: page.slice(0, 40) };
  if (view()) return entry; // the admin trying the box as someone else isn't an acceptance
  try {
    localStorage.setItem(STORE, JSON.stringify([...readAll(), entry].slice(-20)));
  } catch { /* private mode: the agreement still stands, only the note is lost */ }
  return entry;
}

/** What an unlock sends to the gate: the terms version accepted and when. */
export function forGate(): { v: string; at: string } | null {
  const a = own();
  return a ? { v: a.v, at: a.at } : null;
}

/** The agree box inside a lock form. */
export function agreeBox(form: HTMLFormElement): HTMLInputElement | null {
  return form.querySelector<HTMLInputElement>('input[name="terms-agree"]');
}

/**
 * Call first in a lock form's submit handler. True if the box is ticked (and the
 * acceptance is then recorded); false if not, after pointing the visitor at it.
 */
export function agreed(form: HTMLFormElement, page: string, error?: HTMLElement): boolean {
  const box = agreeBox(form);
  if (!box || !box.checked) {
    if (error) {
      error.textContent = 'Tick the box to accept the Terms of Access first.';
      error.hidden = false;
    }
    box?.focus();
    return false;
  }
  recordAcceptance(page);
  return true;
}

/** Untick the box again (after Lock), so the next unlock asks for agreement again. */
export function resetAgree(form: HTMLFormElement) {
  const box = agreeBox(form);
  if (box) box.checked = false;
}
