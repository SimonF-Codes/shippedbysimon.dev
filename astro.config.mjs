// Copyright (c) 2026 Simon Fridlyand. All rights reserved. Proprietary; see LICENSE.
// SPDX-License-Identifier: LicenseRef-Proprietary
import { defineConfig } from 'astro/config';

export default defineConfig({
  site: 'https://shippedbysimon.dev',
  trailingSlash: 'always',
  vite: {
    build: {
      // Never inline scripts or assets: the Content-Security-Policy in
      // Base.astro only allows files served from this site.
      assetsInlineLimit: 0,
    },
  },
});
