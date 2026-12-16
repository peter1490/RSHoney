/**
 * Routes of the sharing module, built on `paths.sharing`. Other modules push indicators to a feed
 * through `sharingPaths.publish` (W1, W6: source addresses, payload hosts, hashes): the sharing
 * page then asks which feed, and the feed page opens its "Add entries" form pre-filled.
 */

import type { IndicatorKind } from '@/api/schemas';
import { paths } from '@/app/paths';

const enc = encodeURIComponent;

export type SharingTab = 'feeds' | 'allow' | 'disclosures';

export const INDICATOR_KINDS = [
  'address',
  'network',
  'url',
  'domain',
  'file_hash',
  'client_fingerprint',
] as const satisfies readonly IndicatorKind[];

/** An indicator named in the URL (`ioc=<kind>:<value>`). */
export interface PushedIndicator {
  kind: IndicatorKind;
  value: string;
}

/** Most indicators carried by a link, and the longest value (a URL). */
export const MAX_PUSHED = 100;
const MAX_VALUE = 2048;
const SESSION = /^ses_[0-7][0-9a-hjkmnp-tv-z]{25}$/;

/** A well-formed session identifier (`ses_` and a ULID). */
export const isSessionId = (s: string) => SESSION.test(s);

function pushQuery(indicators: readonly PushedIndicator[], sessions: readonly string[]): string {
  const p = new URLSearchParams();
  for (const i of indicators.slice(0, MAX_PUSHED)) p.append('ioc', `${i.kind}:${i.value}`);
  for (const s of sessions.slice(0, MAX_PUSHED)) p.append('session', s);
  return p.toString();
}

export const sharingPaths = {
  home: paths.sharing,
  tab: (tab: SharingTab) => (tab === 'feeds' ? paths.sharing : `${paths.sharing}?tab=${enc(tab)}`),
  feed: (id: string) => `${paths.sharing}/feeds/${enc(id)}`,
  disclosure: (id: string) => `${paths.sharing}/disclosures/${enc(id)}`,
  /** The feeds list, asking which feed should carry these indicators (justified by `sessions`). */
  publish: (indicators: readonly PushedIndicator[], sessions: readonly string[] = []) =>
    `${paths.sharing}?${pushQuery(indicators, sessions)}`,
  /** One feed with its "Add entries" form pre-filled. */
  feedWithIndicators: (
    id: string,
    indicators: readonly PushedIndicator[],
    sessions: readonly string[] = [],
  ) => `${paths.sharing}/feeds/${enc(id)}?${pushQuery(indicators, sessions)}`,
  /** The disclosure builder, pre-filled from a novelty candidate and its sessions (W7). */
  newDisclosure: (prefill: { novelty?: string; sessions?: readonly string[] } = {}) => {
    const p = new URLSearchParams({ tab: 'disclosures', new: '1' });
    if (prefill.novelty) p.set('novelty', prefill.novelty);
    for (const s of (prefill.sessions ?? []).slice(0, MAX_PUSHED)) p.append('session', s);
    return `${paths.sharing}?${p.toString()}`;
  },
} as const;

/** Indicators of a URL: known kinds only, non-empty bounded values, at most `MAX_PUSHED`. */
export function parsePushed(params: URLSearchParams): PushedIndicator[] {
  const out: PushedIndicator[] = [];
  for (const raw of params.getAll('ioc')) {
    const i = raw.indexOf(':');
    if (i <= 0) continue;
    const kind = raw.slice(0, i);
    const value = raw.slice(i + 1).trim();
    if (!(INDICATOR_KINDS as readonly string[]).includes(kind)) continue;
    if (value.length === 0 || value.length > MAX_VALUE) continue;
    out.push({ kind: kind as IndicatorKind, value });
    if (out.length >= MAX_PUSHED) break;
  }
  return out;
}

/** Session identifiers of a URL (the justification of pushed indicators). */
export function parseSessions(params: URLSearchParams): string[] {
  return [...new Set(params.getAll('session').filter((s) => SESSION.test(s)))].slice(0, MAX_PUSHED);
}
