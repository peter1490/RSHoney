/**
 * Production build guard. The development sign-in and the mock API must never ship:
 *
 * 1. a production build asked for them (`VITE_RSH_API=mock`, `VITE_RSH_AUTH=dev`) fails;
 * 2. a production bundle that contains either fails, detected by marker strings that
 *    `src/api/mock/mockTransport.ts` and `src/auth/devAdapter.ts` keep in their runtime objects.
 *
 * The app also selects them only behind `import.meta.env.PROD`, so Rollup drops them; this guard
 * proves it on every build.
 */

import type { Plugin } from 'vite';

/** Marker strings of the modules that must not ship (kept equal to the source constants by a test). */
export const FORBIDDEN_MARKERS = {
  __RSH_MOCK_TRANSPORT_INCLUDED__: 'the mock API (src/api/mock)',
  __RSH_DEV_SIGN_IN_INCLUDED__: 'the development sign-in (src/auth/devAdapter.ts)',
} as const;

/** Problems of the environment of a production build. */
export function productionEnvProblems(env: Record<string, string | undefined>): string[] {
  const problems: string[] = [];
  if (env.VITE_RSH_API !== undefined && env.VITE_RSH_API !== 'http')
    problems.push(`VITE_RSH_API=${env.VITE_RSH_API}: production builds use the real API (http)`);
  if (env.VITE_RSH_AUTH !== undefined && env.VITE_RSH_AUTH !== 'oidc')
    problems.push(
      `VITE_RSH_AUTH=${env.VITE_RSH_AUTH}: production builds use single sign-on (oidc)`,
    );
  return problems;
}

/** Problems of the output chunks of a production build. */
export function bundleProblems(chunks: readonly { fileName: string; code: string }[]): string[] {
  const problems: string[] = [];
  for (const chunk of chunks)
    for (const [marker, what] of Object.entries(FORBIDDEN_MARKERS))
      if (chunk.code.includes(marker)) problems.push(`${chunk.fileName} contains ${what}`);
  return problems;
}

/** The Vite plugin: fails `vite build` in production mode on any problem above. */
export function productionGuard(env: Record<string, string | undefined>): Plugin {
  let production = false;
  return {
    name: 'rsh-production-guard',
    apply: 'build',
    configResolved(config) {
      production = config.isProduction;
      if (!production) return;
      const problems = productionEnvProblems(env);
      if (problems.length > 0)
        throw new Error(`Refusing a production build:\n- ${problems.join('\n- ')}`);
    },
    generateBundle(_options, bundle) {
      if (!production) return;
      const chunks = Object.values(bundle).flatMap((item) =>
        item.type === 'chunk' ? [{ fileName: item.fileName, code: item.code }] : [],
      );
      const problems = bundleProblems(chunks);
      if (problems.length > 0)
        this.error(`Refusing a production build:\n- ${problems.join('\n- ')}`);
    },
  };
}
