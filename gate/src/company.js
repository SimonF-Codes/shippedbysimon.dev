// Copyright (c) 2026 Simon Fridlyand. All rights reserved. Proprietary; see LICENSE.
// SPDX-License-Identifier: LicenseRef-Proprietary
//
// How a company name typed on /demos/request/ is compared with the demos' own clients.
// Used by the gate (worker.js) and by the deploy (scripts/gate-deploy.mjs), so both sides reduce
// a name the same way. The gate only ever holds keyed hashes of the reduced names (DEMO_MATCH),
// never the names, and answers with yes or no, never with a name.

const FILLER = new Set(['the', 'inc', 'incorporated', 'llc', 'ltd', 'limited', 'co', 'corp', 'corporation', 'company', 'llp', 'pllc']);

// "The Acme-Bakery, LLC", "acme bakery" and "www.acmebakery.com" all become "acmebakery".
// Nothing looser than that: a near miss is not a match, so guessing has to be exact.
export function reduceCompany(name) {
  let s = String(name || '').normalize('NFKD').replace(/\p{M}/gu, '').toLowerCase().trim();
  const site = /^(?:https?:\/\/)?(?:www\.)?([a-z0-9-]+)(?:\.[a-z]{2,})+\/?$/.exec(s);
  if (site) s = site[1];
  const words = s.replace(/&/g, ' and ').replace(/['’`]/g, '').split(/[^\p{L}\p{N}]+/u).filter(Boolean);
  const kept = words.filter((w) => !FILLER.has(w));
  return (kept.length ? kept : words).join('');
}

// What gets hashed, with the gate's session secret as the key.
export const companyMessage = (name) => `company\n${reduceCompany(name)}`;
