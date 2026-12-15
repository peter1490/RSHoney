import { describe, expect, it } from 'vitest';
import { MOCK_TRANSPORT_MARKER } from '../src/api/mock/mockTransport';
import { DEV_SIGN_IN_MARKER } from '../src/auth/devAdapter';
import {
  bundleProblems,
  FORBIDDEN_MARKERS,
  productionEnvProblems,
  productionGuard,
} from './productionGuard';

describe('production build guard', () => {
  it('knows the markers the mock and the development sign-in carry', () => {
    expect(Object.keys(FORBIDDEN_MARKERS).sort()).toEqual(
      [MOCK_TRANSPORT_MARKER, DEV_SIGN_IN_MARKER].sort(),
    );
  });

  it('refuses a production build configured for the mock or the development sign-in', () => {
    expect(productionEnvProblems({})).toEqual([]);
    expect(productionEnvProblems({ VITE_RSH_API: 'http', VITE_RSH_AUTH: 'oidc' })).toEqual([]);
    expect(productionEnvProblems({ VITE_RSH_API: 'mock' })).toHaveLength(1);
    expect(productionEnvProblems({ VITE_RSH_AUTH: 'dev' })).toHaveLength(1);
  });

  it('refuses a bundle that contains either module', () => {
    expect(bundleProblems([{ fileName: 'a.js', code: 'console.log(1)' }])).toEqual([]);
    expect(
      bundleProblems([
        { fileName: 'b.js', code: `x={kind:"mock",marker:"${MOCK_TRANSPORT_MARKER}"}` },
      ]),
    ).toEqual(['b.js contains the mock API (src/api/mock)']);
    expect(bundleProblems([{ fileName: 'c.js', code: DEV_SIGN_IN_MARKER }])).toHaveLength(1);
  });

  it('throws from the Vite hooks in production mode only', () => {
    const plugin = productionGuard({ VITE_RSH_API: 'mock' });
    const configResolved = plugin.configResolved as (c: { isProduction: boolean }) => void;
    expect(() => configResolved({ isProduction: false })).not.toThrow();
    expect(() => configResolved({ isProduction: true })).toThrow(/Refusing a production build/);

    const clean = productionGuard({});
    (clean.configResolved as (c: { isProduction: boolean }) => void)({ isProduction: true });
    const errors: string[] = [];
    const generate = clean.generateBundle as (
      this: { error: (m: string) => void },
      o: unknown,
      b: Record<string, unknown>,
    ) => void;
    generate.call(
      { error: (m) => errors.push(m) },
      {},
      {
        'index.js': { type: 'chunk', fileName: 'index.js', code: DEV_SIGN_IN_MARKER },
      },
    );
    expect(errors[0]).toMatch(/development sign-in/);
  });
});
