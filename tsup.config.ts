import { defineConfig } from 'tsup'

export default defineConfig({
  entry: ['src/index.ts', 'src/middleware.ts', 'src/web.ts', 'src/advanced.ts'],
  // The middleware imports 'sealtok' by name, so keys and errors are shared with the main entry
  external: ['sealtok'],
  format: ['esm', 'cjs'],
  dts: true,
  splitting: false,
  sourcemap: false,
  clean: true,
  minify: true,
  target: 'node20',
  platform: 'node',
  shims: true,
  esbuildOptions(options) {
    options.banner = {
      js: '"use strict";',
    }
  },
})
