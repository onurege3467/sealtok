import { fileURLToPath } from 'node:url'
import { defineConfig } from 'vitest/config'

export default defineConfig({
  test: {
    globals: true,
    environment: 'node',
    include: ['tests/**/*.test.ts'],
    coverage: {
      provider: 'v8',
      reporter: ['text', 'json', 'html'],
      exclude: [
        'node_modules/',
        'tests/',
        'benchmarks/',
        'dist/',
        '*.config.ts',
      ],
    },
  },
  resolve: {
    alias: {
      '@': './src',
      // sealtok/middleware imports the package by name; tests use the source
      sealtok: fileURLToPath(new URL('./src/index.ts', import.meta.url)),
    },
  },
})
