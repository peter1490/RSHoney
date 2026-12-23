import { describe, expect, it } from 'vitest';

import type { ReplayFrame } from '@/api/schemas';
import { httpFramesByTransaction } from '@/investigation/HttpExchangeView/frames';
import { terminalEventsOf } from '@/modules/sessions/session/model';
import { labWorkerText } from './lab';
import { withheldText } from './withheld';

const frame = (patch: Partial<ReplayFrame>): ReplayFrame => ({
  index: 0,
  at: '2026-01-01T00:00:00Z',
  offset_ms: 0,
  kind: 'http',
  direction: 'client_to_server',
  origin: 'recorded',
  transaction: 'txn_1',
  media_type: 'application/octet-stream',
  data_b64: '',
  length: 40,
  sha256: '',
  truncated: false,
  ...patch,
});

describe('Withheld bytes', () => {
  it('are no empty capture: the side is absent and says why', () => {
    const pair = httpFramesByTransaction([frame({ withheld: 'credential' })]).get('txn_1');
    expect(pair?.request).toBeNull();
    expect(pair?.withheld).toBe('credential');
    expect(terminalEventsOf([frame({ kind: 'terminal', withheld: 'credential' })])).toEqual([]);
  });

  it('are explained by the right that reads them', () => {
    expect(withheldText('recording_unreadable')).toContain('cannot be read');
    expect(withheldText('credential')).toContain('credentials.cleartext');
  });
});

describe('Lab worker presence', () => {
  it('says whether a queued replay will be taken', () => {
    const now = Date.parse('2026-01-01T01:00:00Z');
    const seen = '2026-01-01T00:00:00Z';
    expect(labWorkerText({ connected: true, last_seen: seen }, now)).toMatch(/is connected/);
    expect(labWorkerText({ connected: false, last_seen: seen }, now)).toMatch(/waits until/);
    expect(labWorkerText({ connected: false, last_seen: null }, now)).toMatch(/No lab worker has/);
  });
});
