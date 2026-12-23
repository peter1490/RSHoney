/**
 * What can be said about a kill switch on the nodes, and nothing more. The page is read under
 * stress, so every reading errs on the side of "not confirmed": a switch is in force on the nodes
 * only when every node the API lists reports a kill list that carries it and calls that list
 * applied, and no publication failed. A record that says `engaged` says nothing about the nodes.
 *
 * Read by the fleet pages and by the approval page, which executes releases.
 */

import type { Decoy, KillSwitch, NodeApplication, Sensor } from '@/api/schemas';
import type { BadgeTone } from '@/components';
import { formatInt } from '@/lib/format';

export interface NodeRow {
  /** `farm_node:<name>` or `sensor:<id>`. */
  node: string;
  status: string;
  listStatus: string | null;
  generation: number | null;
  reportedAt: string | null;
  /** Reports a list carrying the change and calls it applied. */
  confirmed: boolean;
  /** A deleted or retired farm node whose machine may still run. */
  leaving: boolean;
  /** Worst first: 0 is the worst. */
  rank: number;
  tone: BadgeTone;
  /** The API's word, or the word itself when the console does not know it. */
  label: string;
  meaning: string;
}

const STATUS: Readonly<
  Record<string, { rank: number; tone: BadgeTone; label: string; meaning: string }>
> = {
  ahead: {
    rank: 0,
    tone: 'danger',
    label: 'Ahead',
    meaning:
      'It reports a list newer than the published one: the control plane was restored, and what this node applies says nothing about this list.',
  },
  silent: {
    rank: 1,
    tone: 'danger',
    label: 'Silent',
    meaning:
      'Nothing was heard from it for 90 seconds or more, or ever: what it does now is not known.',
  },
  pending: {
    rank: 3,
    tone: 'warning',
    label: 'Pending',
    meaning: 'It polls, and has not reported a list carrying this change yet.',
  },
  applied: {
    rank: 5,
    tone: 'success',
    label: 'Applied',
    meaning: 'It reported a kill list carrying this change.',
  },
};

/** What a node's own status word means; unknown words are shown as they are. */
const LIST_WORD: Readonly<Record<string, string>> = {
  applied: 'applied',
  stale: 'stale',
  refused: 'refused',
  unreachable: 'unreachable',
  missing: 'missing',
  unsaved: 'unsaved',
  unknown: 'a word this control plane does not know',
};

export function listWordLabel(word: string | null): string {
  return word === null ? '—' : (LIST_WORD[word] ?? word);
}

export function nodeRow(n: NodeApplication): NodeRow {
  const status: string = n.status;
  const listStatus = n.list_status ?? null;
  const known = STATUS[status];
  const confirmed = status === 'applied' && (listStatus === null || listStatus === 'applied');
  const base = known ?? {
    rank: 2,
    tone: 'warning' as BadgeTone,
    label: status,
    meaning: 'A standing this console does not know: treat it as not applied.',
  };
  // "Applied" with a list the node itself calls stale or refused is not a confirmation.
  const doubtful = status === 'applied' && !confirmed;
  return {
    node: n.node,
    status,
    listStatus,
    generation: n.generation ?? null,
    reportedAt: n.reported_at ?? null,
    confirmed,
    leaving: n.leaving === true,
    rank: doubtful ? 2 : base.rank,
    tone: doubtful ? 'warning' : base.tone,
    label: doubtful ? `Applied, list ${listWordLabel(listStatus)}` : base.label,
    meaning: !doubtful
      ? base.meaning
      : listStatus === 'unsaved'
        ? 'It reported a list carrying this change, but could not store it: a restart would not know it. Treat it as not applied.'
        : 'It reported a list carrying this change, but says it is not applying its list: treat it as not applied.',
  };
}

/** Nodes worst first, then by name. */
export function nodeRows(k: KillSwitch): NodeRow[] {
  return (k.nodes ?? [])
    .map(nodeRow)
    .sort((a, b) => a.rank - b.rank || a.node.localeCompare(b.node));
}

export type Verdict = 'confirmed' | 'waiting' | 'not_published' | 'unknown' | 'over';

/**
 * How long a session switch stays in the kill list (`SESSION_KILL_TTL` in
 * `crates/rsh-api/src/modules/fleet`). The server never releases its record.
 */
export const SESSION_KILL_TTL_MS = 24 * 3_600_000;

/** A session switch the server no longer sends to any node, although it still reads `engaged`. */
export function isOver(k: KillSwitch, now: number): boolean {
  return (
    k.state === 'engaged' &&
    k.scope === 'session' &&
    now - Date.parse(k.engaged_at) > SESSION_KILL_TTL_MS
  );
}

export interface Standing {
  verdict: Verdict;
  tone: BadgeTone;
  /** One line a person under stress can read. */
  headline: string;
  /** The counts behind it ("2 pending, 1 silent"), or what is missing. */
  detail: string;
  /** Short form for a table cell ("3 of 5 applied"). */
  short: string;
  total: number;
  confirmed: number;
}

const plural = (n: number, one: string, many = `${one}s`) =>
  `${formatInt(n)} ${n === 1 ? one : many}`;

/** The counts of the nodes that are not confirmed, worst first ("1 silent, 2 pending"). */
function others(rows: readonly NodeRow[]): string {
  const counts = new Map<string, number>();
  for (const r of rows) if (!r.confirmed) counts.set(r.label, (counts.get(r.label) ?? 0) + 1);
  return [...counts].map(([label, n]) => `${formatInt(n)} ${label.toLowerCase()}`).join(', ');
}

/** Says when unconfirmed nodes are ones that were removed: their machines may still run. */
function leavingNote(rows: readonly NodeRow[]): string {
  const n = rows.filter((r) => r.leaving && !r.confirmed).length;
  if (n === 0) return '';
  return n === 1
    ? ' One of them is a deleted or retired node whose machine may still run.'
    : ` ${formatInt(n)} of them are deleted or retired nodes whose machines may still run.`;
}

export function standing(k: KillSwitch, now: number): Standing {
  const rows = nodeRows(k);
  const total = rows.length;
  const confirmed = rows.filter((r) => r.confirmed).length;
  const released = k.state === 'released';
  const what = released ? 'the release' : 'this switch';
  const counts = { total, confirmed };
  if (isOver(k, now))
    return {
      ...counts,
      verdict: 'over',
      tone: 'neutral',
      headline: 'Over: it left the kill list after 24 hours',
      detail:
        'The record still says engaged. No node receives it any more, and no session lasts that long.',
      short: 'Over',
    };
  if (k.publication_error != null || k.kill_list_generation == null)
    return {
      ...counts,
      verdict: 'not_published',
      tone: 'danger',
      headline: released ? 'The release is not on the nodes' : 'The nodes do not have this switch',
      detail: `No published kill list carries ${what} yet.`,
      short: 'Not published',
    };
  if (total === 0)
    return {
      ...counts,
      verdict: 'unknown',
      tone: 'warning',
      headline: `Whether any node applies ${what} is not known`,
      detail: 'The API lists no node for it.',
      short: 'No node listed',
    };
  if (confirmed === total)
    return {
      ...counts,
      verdict: 'confirmed',
      tone: 'success',
      headline: released
        ? `Release applied by all ${plural(total, 'node')}`
        : `Applied by all ${plural(total, 'node')}`,
      detail: 'Every node listed reports a kill list carrying it.',
      short: `${formatInt(confirmed)} of ${formatInt(total)} applied`,
    };
  const worst = rows[0];
  return {
    ...counts,
    verdict: 'waiting',
    tone: worst && worst.tone === 'danger' ? 'danger' : 'warning',
    headline: `${formatInt(confirmed)} of ${plural(total, 'node')} ${
      released ? 'have applied the release' : 'apply this switch'
    }`,
    detail: `Not confirmed: ${others(rows)}.${leavingNote(rows)}`,
    short: `${formatInt(confirmed)} of ${formatInt(total)} applied`,
  };
}

export interface Problem {
  /** What failed, in the console's words. */
  title: string;
  /** The server's words. */
  words: string;
  /** What follows from it. */
  consequence: string;
  tone: 'danger' | 'warning' | 'info';
}

/** What the server said it could not do, in the order of what matters. */
export function problems(k: KillSwitch): Problem[] {
  const out: Problem[] = [];
  // After a release the desired state carries the restored states: what was not restored, or not
  // published, stays stopped on the nodes.
  const released = k.state === 'released';
  if (k.publication_error)
    out.push({
      title: 'The kill list was not published',
      words: k.publication_error,
      consequence:
        'The nodes do not have the change until a later publication (the next one, or the next node pull).',
      tone: 'danger',
    });
  if (k.not_changed && k.not_changed.length > 0)
    out.push({
      title: released ? 'Objects that were not restored' : 'Records that could not be changed',
      words: k.not_changed.join('; '),
      consequence: released
        ? 'They stay stopped until someone changes their state.'
        : 'What is published follows the switches, not these records.',
      tone: 'warning',
    });
  if (k.desired_state_error)
    out.push({
      title: 'The desired state was not published',
      words: k.desired_state_error,
      consequence: released
        ? 'What the release restored does not reach the nodes until the desired state is published.'
        : 'The kill list does not depend on it.',
      tone: 'warning',
    });
  if (k.notification_failure)
    out.push({
      title: 'Operators were not notified',
      words: k.notification_failure,
      consequence: 'Tell them another way: the change stands either way.',
      tone: 'warning',
    });
  if (k.notice)
    out.push({
      title: 'Note from the server',
      words: k.notice,
      consequence: '',
      tone: 'info',
    });
  return out;
}

// --- What a release puts back ---------------------------------------------------------------

export interface ReleaseItem {
  /** `decoy:<id>`, `sensor:<id>` or `farm_node:<name>`. */
  object: string;
  /** The state it returns to. */
  state: string;
  /** Why it stays stopped, or why that cannot be told. */
  why: string | null;
}

export interface ReleaseEffect {
  back: ReleaseItem[];
  stays: ReleaseItem[];
  /** The console could not tell whether another switch covers these. */
  unsure: ReleaseItem[];
}

export interface Lookups {
  decoys: ReadonlyMap<string, Decoy>;
  sensors: ReadonlyMap<string, Sensor>;
  /** Whether `sensors` holds every sensor: without it, "none carries this decoy" cannot be said. */
  allSensors: boolean;
}

const carries = (decoy: Decoy, sensor: Sensor) =>
  sensor.addresses.some((a) => decoy.addresses.includes(a));

/** Whether `k` stops the object (`crates/rsh-api/src/modules/fleet`, `covers_decoy`). */
export function covers(
  k: KillSwitch,
  kind: string,
  id: string,
  lookups: Lookups,
): boolean | 'unsure' {
  if (k.scope === 'global') return true;
  if (k.scope === 'session' || k.scope === 'twin_farm' || kind === 'farm_node') return false;
  const target = k.target ?? '';
  const sensors = [...lookups.sensors.values()].filter((s) =>
    k.scope === 'sensor' ? s.id === target : k.scope === 'sensor_group' && s.group === target,
  );
  if (kind === 'sensor') {
    if (k.scope === 'sensor') return target === id;
    if (k.scope !== 'sensor_group') return false;
    const sensor = lookups.sensors.get(id);
    return sensor ? sensor.group === target : 'unsure';
  }
  if (k.scope === 'decoy') return target === id;
  const decoy = lookups.decoys.get(id);
  if (!decoy) return 'unsure';
  if (k.scope === 'sensor_group' && decoy.sensor_group === target) return true;
  if (sensors.some((s) => carries(decoy, s))) return true;
  // A sensor that was not read may be the one that carries it.
  const missing = k.scope === 'sensor' ? !lookups.sensors.has(target) : !lookups.allSensors;
  return missing ? 'unsure' : false;
}

/**
 * What releasing `k` would put back and leave stopped, as far as the console can tell from the
 * switch, the other engaged switches and the fleet it read. The request the API files says it
 * again, from what the server holds: that answer wins.
 */
export function releaseEffect(
  k: KillSwitch,
  engaged: readonly KillSwitch[],
  lookups: Lookups,
  keep: { all: boolean; decoys: ReadonlySet<string> },
  /** Why `engaged` may not hold every engaged switch (a list cut, or out of date). */
  incomplete: string | null = null,
): ReleaseEffect {
  const effect: ReleaseEffect = { back: [], stays: [], unsure: [] };
  const others = engaged.filter((o) => o.id !== k.id && o.state === 'engaged');
  const kept = new Set([...(k.keep_paused?.decoys ?? []), ...keep.decoys]);
  const keepAll = keep.all || k.keep_paused?.all === true;
  for (const prior of k.previous ?? []) {
    const [kind = '', id = ''] = prior.object.split(/:(.*)/s);
    const item = { object: prior.object, state: prior.state, why: null };
    if (kind === 'decoy' && (keepAll || kept.has(id))) {
      effect.stays.push({ ...item, why: 'chosen to stay paused' });
      continue;
    }
    let unsure = false;
    let covering: KillSwitch | null = null;
    for (const other of others) {
      const c = covers(other, kind, id, lookups);
      if (c === true) {
        covering = other;
        break;
      }
      if (c === 'unsure') unsure = true;
    }
    if (covering)
      effect.stays.push({ ...item, why: `another engaged switch covers it (${covering.id})` });
    else if (unsure) effect.unsure.push({ ...item, why: 'another engaged switch may cover it' });
    else if (incomplete) effect.unsure.push({ ...item, why: incomplete });
    else effect.back.push(item);
  }
  return effect;
}

/** Decoys the switch paused, which a release can leave paused. */
export function pausedDecoys(k: KillSwitch): string[] {
  return (k.previous ?? [])
    .filter((p) => p.object.startsWith('decoy:'))
    .map((p) => p.object.slice('decoy:'.length));
}

/** Whether any node is ahead of the published list (the control plane was restored). */
export function hasAheadNodes(k: KillSwitch): boolean {
  return (k.nodes ?? []).some((n) => n.status === 'ahead');
}

/** How often to read again: often until the nodes are confirmed, then to notice a change. */
export function refreshInterval(k: KillSwitch | undefined, now: number): number {
  const verdict = k ? standing(k, now).verdict : null;
  return verdict === 'confirmed' || verdict === 'over' ? 30_000 : 5_000;
}

/** A reading older than this, a few intervals, no longer says what is true now. */
export function staleAfter(intervalMs: number): number {
  return Math.max(3 * intervalMs, 20_000);
}
