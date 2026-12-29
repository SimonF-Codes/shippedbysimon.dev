// Copyright (c) 2026 Simon Fridlyand. All rights reserved. Proprietary; see LICENSE.
// SPDX-License-Identifier: LicenseRef-Proprietary
//
// The key a deploy seals the private files with (demos, project list, museum). The deploy workflow
// makes a new random one each time, seals with it, and hands it to the gate, which gives it only
// to the admin's own Google sign-in. It isn't stored in GitHub, 1Password or the database.
import { randomBytes } from 'node:crypto';

export function sealKey() {
  const key = process.env.SEAL_KEY ?? '';
  if (key.length >= 32) return key;
  if (process.env.CI || key) {
    console.error('SEAL_KEY is missing or shorter than 32 characters: the deploy workflow makes it.');
    process.exit(1);
  }
  // On a computer there's no gate to hand it to, so this only proves the sealing works.
  console.log('No SEAL_KEY: sealing with a throwaway one. Nothing sealed here can be opened again.');
  return randomBytes(32).toString('hex');
}
