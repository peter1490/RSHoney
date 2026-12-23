import { describe, expect, it } from 'vitest';
import { PREFIXES } from '@/test/a11ySweep';
import { routePatterns } from '@/test/pages';

describe('accessibility runs', () => {
  it('cover every route of the console', () => {
    const prefixes: string[] = Object.values(PREFIXES).flat();
    const left = routePatterns().filter(
      (p) => !prefixes.some((prefix) => p === prefix || p.startsWith(`${prefix}/`)),
    );
    expect(left).toEqual([]);
    expect(routePatterns().length).toBeGreaterThanOrEqual(80);
  });
});
