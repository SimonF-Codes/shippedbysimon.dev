// Copyright (c) 2026 Simon Fridlyand. All rights reserved. Proprietary; see LICENSE.
// SPDX-License-Identifier: LicenseRef-Proprietary
//
// What the browser sends the gate instead of a password, and what the gate keeps
// to check it. Must match gateProof() in src/pages/demos.astro.
import { createHash } from 'node:crypto';

export const proof = (password) => createHash('sha256').update(`shippedbysimon-gate-v1\n${password}`).digest('base64');
export const verifier = (password) => createHash('sha256').update(proof(password)).digest('hex');
export const secretName = (id) => `${id.toUpperCase().replace(/-/g, '_')}_PASSWORD`;
