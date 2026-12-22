import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { beforeAll, describe, expect, it } from 'vitest';
import { CONTRACT_PATH, coverage, COVERAGE_PATH } from '../../scripts/coverage.mjs';

/** Reading the whole source with the compiler takes a few seconds. */
const TIMEOUT = 60_000;

let report: Awaited<ReturnType<typeof coverage>>;
beforeAll(async () => {
  report = await coverage();
}, TIMEOUT);

describe('Coverage of the contract', () => {
  it('has a page or a written reason for every operation', () => {
    expect(report.missing).toEqual([]);
  });

  it('keeps no reason for an operation a page reaches or the contract no longer has', () => {
    expect(report.stale).toEqual([]);
  });

  it('has an up-to-date COVERAGE.md (run `npm run coverage`)', () => {
    expect(readFileSync(COVERAGE_PATH, 'utf8')).toBe(report.markdown);
  });

  it(
    'fails for an operation nobody has given a page',
    async () => {
      const contract = JSON.parse(readFileSync(CONTRACT_PATH, 'utf8')) as {
        paths: Record<string, unknown>;
      };
      contract.paths['/api/v1/not-in-the-console'] = {
        post: { operationId: 'notInTheConsole', tags: ['admin'] },
      };
      const dir = mkdtempSync(join(tmpdir(), 'rsh-coverage-'));
      try {
        const contractPath = join(dir, 'openapi.json');
        writeFileSync(contractPath, JSON.stringify(contract));
        const changed = await coverage({ contractPath });
        expect(changed.missing).toEqual(['notInTheConsole']);
        expect(changed.markdown).toContain('**Missing**');
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    },
    TIMEOUT,
  );

  it('does not count an id that only gates a button as a page', () => {
    // The decoy and sensor pages ask whether the caller may engage; the call is on one page.
    expect([...(report.pages.get('engageKillSwitch') ?? [])]).toEqual(['/fleet/kill-switches']);
    expect(report.pages.has('pullKillSwitches')).toBe(false);
  });
});
