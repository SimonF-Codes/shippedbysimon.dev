// Copyright (c) 2026 Simon Fridlyand. All rights reserved. Proprietary; see LICENSE.
// SPDX-License-Identifier: LicenseRef-Proprietary
//
// Each demo's own key, made from the deploy's seal key. The deploy seals a demo with it
// (scripts/encrypt-demos.mjs) and the gate gives it to the people that demo is shared with, so
// having one demo's key says nothing about another's or about the seal key.
export async function demoKey(sealKey, id) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey('raw', enc.encode(sealKey), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const mac = new Uint8Array(await crypto.subtle.sign('HMAC', key, enc.encode(`demo-key-v1\n${id}`)));
  return [...mac].map((x) => x.toString(16).padStart(2, '0')).join('');
}
