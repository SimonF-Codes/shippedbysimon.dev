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
