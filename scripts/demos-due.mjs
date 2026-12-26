// Copyright (c) 2026 Simon Fridlyand. All rights reserved. Proprietary; see LICENSE.
// SPDX-License-Identifier: LicenseRef-Proprietary
// For the scheduled deploy: is any demo due to come down today?
// Writes due=true or due=false to $GITHUB_OUTPUT (or prints it locally),
// so the daily run only rebuilds the site on a take-down day.

import { appendFile, readdir, readFile } from 'node:fs/promises';
import path from 'node:path';

const SRC = path.resolve(import.meta.dirname, '..', 'blog-drafts', 'demos');
const today = new Date().toISOString().slice(0, 10);
const yesterday = new Date(Date.now() - 86_400_000).toISOString().slice(0, 10); // in case yesterday's run was missed

let due = false;
for (const e of await readdir(SRC, { withFileTypes: true }).catch(() => [])) {
  if (!e.isDirectory()) continue;
  const meta = JSON.parse(await readFile(path.join(SRC, e.name, 'demo.json'), 'utf8').catch(() => '{}'));
  if (meta.expires === today || meta.expires === yesterday) due = true;
}
const line = `due=${due}\n`;
if (process.env.GITHUB_OUTPUT) await appendFile(process.env.GITHUB_OUTPUT, line);
else process.stdout.write(line);
