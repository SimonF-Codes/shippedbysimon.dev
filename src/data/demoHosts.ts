// Copyright (c) 2026 Simon Fridlyand. All rights reserved. Proprietary; see LICENSE.
// SPDX-License-Identifier: LicenseRef-Proprietary
// Outside services that decrypted demos on /demos/ may use. Only the /demos/
// page's security policy lists them; every other page stays self-only.
// Keep each entry as narrow as the demo needs, never a bare "https:" or "*".
export const demoHosts = {
  // Map library (MapLibre GL) served from a CDN.
  script: ['https://cdnjs.cloudflare.com/ajax/libs/maplibre-gl/'],
  style: ['https://cdnjs.cloudflare.com/ajax/libs/maplibre-gl/', 'https://fonts.googleapis.com'],
  font: ['https://fonts.gstatic.com'],
  // Free map tiles and styles, and place search. No keys.
  connect: ['https://tiles.openfreemap.org', 'https://photon.komoot.io'],
  img: ['https://tiles.openfreemap.org'],
};
