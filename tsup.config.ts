import { defineConfig } from 'tsup'

export default defineConfig({
  entry: ['src/index.ts'],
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
