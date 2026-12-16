import { fileURLToPath } from 'node:url';
import react from '@vitejs/plugin-react';
import { loadEnv } from 'vite';
import { defineConfig } from 'vitest/config';
import { productionGuard } from './tooling/productionGuard.ts';

// Development server only: `RSH_DEV_API_PROXY=http://127.0.0.1:8081` forwards the contract's
// paths to a running API, so the console and the API share an origin as they do when deployed
// (`deploy/dev/demo/console.sh`). Not a `VITE_` variable: it never reaches the bundle.
const devApi = process.env.RSH_DEV_API_PROXY?.trim();
const devProxy = devApi
  ? Object.fromEntries(
      ['/api', '/healthz', '/readyz'].map((p) => [p, { target: devApi, changeOrigin: true }]),
    )
  : undefined;

export default defineConfig(({ mode }) => ({
  plugins: [react(), productionGuard({ ...process.env, ...loadEnv(mode, process.cwd(), 'VITE_') })],
  resolve: {
    alias: {
      '@': fileURLToPath(new URL('./src', import.meta.url)),
    },
  },
  server: {
    port: 5173,
    strictPort: false,
    proxy: devProxy,
  },
  build: {
    target: 'es2023',
    sourcemap: true,
    chunkSizeWarningLimit: 900,
  },
  test: {
    environment: 'jsdom',
    setupFiles: ['./src/test/setup.ts'],
    css: { modules: { classNameStrategy: 'non-scoped' } },
    restoreMocks: true,
    testTimeout: 15000,
  },
}));
