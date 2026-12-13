// Copyright (c) 2026 Simon Fridlyand. All rights reserved. Proprietary; see LICENSE.
// SPDX-License-Identifier: LicenseRef-Proprietary
// Fails if any private string shows up in the built site.
//
//   node scripts/check-leaks.mjs <markers file> [dist folder]
//
// The markers file has one string per line. The demos' encrypt step writes one
// (demo names, client names and any `markers` from demo.json) when
// DEMOS_MARKERS_FILE is set; the deploy runs this after building, before
// anything is published. Matching ignores case. Built files are read as raw
// bytes, so text inside images or fonts is checked too.

import { readdir, readFile } from 'node:fs/promises';
import path from 'node:path';

const [markerFile, dist = 'dist'] = process.argv.slice(2);
if (!markerFile) {
  console.error('Usage: node scripts/check-leaks.mjs <markers file> [dist folder]');
  process.exit(1);
}
const markers = (await readFile(markerFile, 'utf8'))
  .split(/\r?\n/)
  .map((m) => m.trim())
  .filter(Boolean);

async function* files(dir) {
  for (const e of await readdir(dir, { withFileTypes: true })) {
    const full = path.join(dir, e.name);
    if (e.isDirectory()) yield* files(full);
    else yield full;
  }
}

const needles = markers.map((m) => ({ m, lower: Buffer.from(m.toLowerCase(), 'utf8') }));
// Encrypted files are random-looking base64 and bytes, where a short word can
// turn up by chance. They're checked for the longer markers only.
const ENCRYPTED = /^(_private[\\/]|projects[\\/]design-museum[\\/](m[\\/]|[^\\/]+\.sealed\.json$))/;
const LONG = 10;
let found = 0;
let checked = 0;
for await (const file of files(dist)) {
  checked++;
  const hay = Buffer.from((await readFile(file)).toString('latin1').toLowerCase(), 'latin1');
  const rel = path.relative(dist, file);
  for (const { m, lower } of needles) {
    if (ENCRYPTED.test(rel) && m.length < LONG) continue;
    if (hay.includes(lower)) {
      // Say which file, but not which string: the deploy log may be public.
      console.error(`Private text found in ${rel} (marker ${markers.indexOf(m) + 1})`);
      found++;
    }
  }
}
if (found) {
  console.error(`${found} leak(s). Nothing was published.`);
  process.exit(1);
}
console.log(`No private text in ${checked} built file(s) (${markers.length} marker(s) checked).`);
