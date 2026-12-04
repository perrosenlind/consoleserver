/// <reference types="vitest/config" />
import { mkdirSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { defineConfig, type Plugin, type PluginOption, type UserConfig } from 'vite';

const outDir = resolve(import.meta.dirname, '../internal/app/webui/dist');

/**
 * emptyOutDir wipes internal/app/webui/dist, including the tracked .keep
 * placeholder that keeps go:embed happy on a fresh checkout. Recreate it
 * (0 bytes, so git sees no change) after every build.
 */
function keepPlaceholder(): Plugin {
  return {
    name: 'csd-keep-placeholder',
    apply: 'build',
    closeBundle() {
      mkdirSync(outDir, { recursive: true });
      writeFileSync(resolve(outDir, '.keep'), '');
    },
  };
}

export default defineConfig(async ({ mode }): Promise<UserConfig> => {
  const plugins: PluginOption[] = [keepPlaceholder()];
  const isMock = mode === 'mock';
  if (isMock) {
    // Dev-only fake backend; never imported by src/ so it can't reach the bundle.
    // Feature mocks come first: the main mock answers every other /api/v1 path
    // (404 included). Ops and terminal-plus are mounted inside mockBackend().
    const { mockBackend } = await import('./mock/plugin.ts');
    const { networkMock } = await import('./mock/network.ts');
    const { filesMockPlugin } = await import('./mock/files.ts');
    // The auth mock goes first: it gates every /api/v1 route behind the fake login.
    const { authMock } = await import('./mock/auth.ts');
    plugins.push(authMock(), networkMock(), filesMockPlugin(), mockBackend());
  }
  const apiTarget = process.env.CSD_API_TARGET ?? 'http://127.0.0.1:8080';

  return {
    base: '/',
    plugins,
    oxc: {
      jsx: { runtime: 'automatic', importSource: 'preact' },
    },
    build: {
      outDir,
      emptyOutDir: true,
      target: 'es2022',
      sourcemap: false,
      chunkSizeWarningLimit: 700,
    },
    server: {
      port: 5173,
      proxy: isMock
        ? undefined
        : {
            '/api': { target: apiTarget, changeOrigin: true, ws: true },
            '/mcp': { target: apiTarget, changeOrigin: true },
          },
    },
    test: {
      environment: 'jsdom',
      setupFiles: ['src/test/setup.ts'],
      include: ['src/**/*.test.ts', 'src/**/*.test.tsx', 'mock/**/*.test.ts'],
      coverage: {
        provider: 'v8',
        include: ['src/**/*.{ts,tsx}', 'mock/state.ts'],
        exclude: ['src/**/*.test.{ts,tsx}', 'src/test/**', 'src/main.tsx', 'src/**/*.d.ts'],
        reporter: ['text-summary', 'text'],
      },
    },
  };
});
