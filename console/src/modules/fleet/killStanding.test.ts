import { describe, expect, it } from 'vitest';
import type { Decoy, KillSwitch, NodeApplication, Sensor } from '@/api/schemas';
import { hasAheadNodes, nodeRows, problems, releaseEffect, standing } from './killStanding';

const node = (name: string, status: string, list: string | null = 'applied'): NodeApplication => ({
  node: `farm_node:${name}`,
  status: status as NodeApplication['status'],
  list_status: list,
  generation: 5,
});

const engaged = (over: Partial<KillSwitch> = {}): KillSwitch => ({
  id: 'ksw_1',
  scope: 'global',
  target: null,
  reason: 'r',
  state: 'engaged',
  engaged_by: 'a',
  engaged_at: '2026-12-14T10:00:00Z',
  affected: [],
  kill_list_generation: 5,
  nodes: [node('a', 'applied'), node('b', 'applied')],
  ...over,
});

describe('standing of a kill switch', () => {
  it('is confirmed only when every node applies it', () => {
    expect(standing(engaged())).toMatchObject({
      verdict: 'confirmed',
      headline: 'Applied by all 2 nodes',
    });
  });

  it.each([
    ['pending', 'applied', 'warning'],
    ['silent', 'applied', 'danger'],
    ['ahead', 'applied', 'danger'],
    ['applied', 'refused', 'warning'],
    ['applied', 'stale', 'warning'],
    ['quarantined', 'applied', 'warning'],
  ])('is not confirmed with a node %s, list %s', (status, list, tone) => {
    const s = standing(engaged({ nodes: [node('a', 'applied'), node('b', status, list)] }));
    expect(s).toMatchObject({ verdict: 'waiting', confirmed: 1, total: 2, tone });
    expect(s.headline).toBe('1 of 2 nodes apply this switch');
  });

  it('shows a word it does not know as it is, and puts it before the pending ones', () => {
    const rows = nodeRows(
      engaged({
        nodes: [node('a', 'pending'), node('b', 'quarantined'), node('c', 'silent')],
      }),
    );
    expect(rows.map((r) => r.label)).toEqual(['Silent', 'quarantined', 'Pending']);
    expect(rows[1]?.meaning).toMatch(/treat it as not applied/);
  });

  it('says the nodes do not have it when nothing was published, whatever they report', () => {
    for (const over of [
      { publication_error: 'signer unreachable' },
      { kill_list_generation: null },
    ])
      expect(standing(engaged(over))).toMatchObject({
        verdict: 'not_published',
        tone: 'danger',
        headline: 'The nodes do not have this switch',
      });
  });

  it('does not know when the API lists no node', () => {
    expect(standing(engaged({ nodes: [] }))).toMatchObject({ verdict: 'unknown' });
    expect(standing(engaged({ nodes: undefined }))).toMatchObject({ verdict: 'unknown' });
  });

  it('speaks of the release once released', () => {
    expect(standing(engaged({ state: 'released' })).headline).toBe(
      'Release applied by all 2 nodes',
    );
  });

  it('notices a node ahead of the published list', () => {
    expect(hasAheadNodes(engaged())).toBe(false);
    expect(hasAheadNodes(engaged({ nodes: [node('a', 'ahead')] }))).toBe(true);
  });

  it('keeps the server’s words for what it could not do, and ranks a note last', () => {
    const list = problems(
      engaged({
        publication_error: 'signer unreachable',
        desired_state_error: 'invalid object',
        notification_failure: 'smtp down',
        not_changed: ['decoy:x: conflict'],
        notice: 'nothing deployed',
      }),
    );
    expect(list.map((p) => p.words)).toEqual([
      'signer unreachable',
      'decoy:x: conflict',
      'invalid object',
      'smtp down',
      'nothing deployed',
    ]);
    expect(list.at(-1)?.tone).toBe('info');
  });
});

describe('what a release puts back', () => {
  const decoy = (group: string, address: string) =>
    ({ sensor_group: group, addresses: [address] }) as unknown as Decoy;
  const sensor = (id: string, group: string, address: string) =>
    ({ id, group, addresses: [address] }) as unknown as Sensor;
  const released = engaged({
    previous: [
      { object: 'decoy:d1', state: 'active' },
      { object: 'decoy:d2', state: 'approved' },
      { object: 'decoy:d3', state: 'active' },
      { object: 'decoy:gone', state: 'active' },
      { object: 'farm_node:f1', state: 'active' },
    ],
  });
  const lookups = {
    decoys: new Map([
      ['d1', decoy('g1', '10.0.0.1')],
      ['d2', decoy('g1', '10.0.0.2')],
      ['d3', decoy('g2', '10.0.0.3')],
    ]),
    sensors: new Map([['s1', sensor('s1', 'g3', '10.0.0.2')]]),
  };
  const other = engaged({ id: 'ksw_2', scope: 'sensor', target: 's1' });
  const none = { all: false, decoys: new Set<string>() };
  const names = (items: readonly { object: string }[]) => items.map((i) => i.object);

  it('puts everything back when nothing else covers it', () => {
    const e = releaseEffect(released, [released], lookups, none);
    expect(e.back).toHaveLength(5);
    expect(e.stays).toEqual([]);
  });

  it('keeps what is chosen and what another switch covers, and says what it cannot tell', () => {
    const e = releaseEffect(released, [released, other], lookups, {
      all: false,
      decoys: new Set(['d3']),
    });
    expect(names(e.back)).toEqual(['decoy:d1', 'farm_node:f1']);
    expect(names(e.stays)).toEqual(['decoy:d2', 'decoy:d3']);
    expect(e.stays[0]?.why).toMatch(/ksw_2/);
    expect(names(e.unsure)).toEqual(['decoy:gone']);
  });

  it('keeps every decoy when asked, and what was recorded before', () => {
    const all = releaseEffect(released, [], lookups, { all: true, decoys: new Set() });
    expect(names(all.back)).toEqual(['farm_node:f1']);
    const recorded = releaseEffect(
      { ...released, keep_paused: { decoys: ['d1'] } },
      [],
      lookups,
      none,
    );
    expect(names(recorded.stays)).toEqual(['decoy:d1']);
  });

  it('keeps everything under an engaged global switch', () => {
    const global = engaged({ id: 'ksw_3' });
    const e = releaseEffect(released, [global], lookups, none);
    expect(e.back).toEqual([]);
    expect(e.stays).toHaveLength(5);
  });
});
