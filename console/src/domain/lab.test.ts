import { describe, expect, it } from 'vitest';
import { labJobStanding, labPresenceText } from './lab';

const NOW = Date.parse('2026-12-14T12:00:00Z');
const worker = { id: 'lbw_1', name: 'bench-1.example' };

describe('labPresenceText', () => {
  it('never says a job runs when no worker has called', () => {
    expect(labPresenceText({ worker_last_seen: null }, NOW)).toBe(
      'No worker with a valid key has called: queued jobs wait until one does.',
    );
    expect(labPresenceText({ worker_last_seen: '2026-12-14T11:58:00Z' }, NOW)).toMatch(
      /^A lab worker last called 2 min ago\. A queued job waits/,
    );
    expect(labPresenceText(undefined, NOW)).toBeNull();
  });
});

describe('labJobStanding', () => {
  it('reads a queued job as waiting, with when it is offered again', () => {
    expect(labJobStanding({ state: 'queued' }, NOW).label).toBe('Waiting for a worker');
    expect(labJobStanding({ state: 'queued', not_before: '2026-12-14T12:05:00Z' }, NOW)).toEqual({
      label: 'Waiting to retry',
      tone: 'warning',
      detail: 'not offered to a worker before 2026-12-14 12:05:00Z',
    });
    expect(labJobStanding({ state: 'queued', not_before: '2026-12-14T11:00:00Z' }, NOW).label).toBe(
      'Waiting for a worker',
    );
  });

  it('calls a finished job reported, never a success', () => {
    // The server ends a job `done` when a worker reports, whether or not anything was sent.
    expect(labJobStanding({ state: 'done' }, NOW)).toEqual({
      label: 'Reported',
      tone: 'neutral',
      detail: null,
    });
  });

  it('does not call a lapsed lease held', () => {
    const held = { state: 'leased', worker, lease_expires_at: '2026-12-14T12:06:00Z' } as const;
    expect(labJobStanding(held, NOW)).toMatchObject({
      label: 'Held by a worker',
      detail: 'bench-1.example, lease until 2026-12-14 12:06:00Z',
    });
    expect(
      labJobStanding({ ...held, lease_expires_at: '2026-12-14T11:59:00Z' }, NOW),
    ).toMatchObject({ label: 'Lease lapsed, waiting', tone: 'warning' });
  });
});
