/**
 * What a farm node says it runs (`NodeHealth.content`), in plain words. The words follow the
 * definitions of the server's enumerations (`rsh-core` `fleet/catalogue.rs`). A code this
 * console does not know is shown as it is: it is a problem all the same.
 */

import type { NodeHealth, NodeReport } from '@/api/schemas';

const DOCUMENT_FAILURE: Readonly<Record<string, string>> = {
  wrong_node: 'Refuses its desired state: the document names another node',
  unnamed: 'Refuses its desired state: the document names no node, and an earlier one did',
  bad_signature: 'Refuses its desired state: no key it trusts verifies it',
  unreadable: 'Refuses its desired state: it cannot read it',
  outdated: 'Refuses its desired state: it is older than the one it applied',
  too_large: 'Refuses its desired state: it is larger than the node accepts',
  not_stored: 'Could not store the desired state: a restart would not know it',
};

const CONTENT_FAILURE: Readonly<Record<string, string>> = {
  unreachable: 'the control plane did not answer',
  missing: 'the control plane does not have it',
  mismatch: 'the bytes are not the ones named',
  unsigned: 'a required signature is absent',
  bad_signature: 'the signature does not verify',
  invalid: 'refused by the checks a local file passes',
  too_large: 'over a size limit',
  outdated: 'older than what the node accepted before',
  storage: 'the node could not write it',
};

const ITEM_KIND: Readonly<Record<string, string>> = {
  catalogue: 'Catalogue',
  persona: 'Persona',
  release: 'Profile release',
  world: 'World',
};

const DECOY_FAILURE: Readonly<Record<string, string>> = {
  content_unavailable: 'a persona or release it needs is not on the node',
  build_failed: 'building it failed (see the node’s log)',
};

const SOURCE: Readonly<Record<string, string>> = {
  delivered: 'From the control plane',
  local: 'From a file on the node',
};

const word = (words: Readonly<Record<string, string>>, code: string): string =>
  Object.hasOwn(words, code) ? (words[code] as string) : code;

export const documentFailureWords = (code: string): string => word(DOCUMENT_FAILURE, code);
export const contentFailureWords = (code: string): string => word(CONTENT_FAILURE, code);
export const itemKindWords = (code: string): string => word(ITEM_KIND, code);
export const decoyFailureWords = (code: string): string => word(DECOY_FAILURE, code);
export const sourceWords = (code: string): string => word(SOURCE, code);

const count = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;

/** What the report says is wrong, one short phrase per kind of trouble. */
export function reportTroubles(report: NodeReport): string[] {
  const out: string[] = [];
  const refusals = report.desired_state_problems ?? [];
  if (refusals.length > 0)
    out.push(
      refusals.some((c) => c === 'not_stored') ? 'Desired state not kept' : 'Desired state refused',
    );
  const content = report.problems?.length ?? 0;
  if (content > 0) out.push(count(content, 'content problem', 'content problems'));
  const failed = report.failed?.length ?? 0;
  if (failed > 0) out.push(count(failed, 'decoy not built', 'decoys not built'));
  return out;
}

/** The age of a report, in the coarsest unit that still says how old it is. */
export function ageWords(seconds: number): string {
  if (seconds < 120) return `${Math.max(0, Math.round(seconds))} s old`;
  if (seconds < 7_200) return `${Math.floor(seconds / 60)} min old`;
  if (seconds < 172_800) return `${Math.floor(seconds / 3_600)} h old`;
  return `${Math.floor(seconds / 86_400)} d old`;
}

/**
 * How old a node's content report is at `now`, `''` without one. Counted from when it was made,
 * so a page left open with one health read goes on counting (`content_age_seconds` would not).
 */
export function reportAge(n: NodeHealth, now: number): string {
  const at = Date.parse(n.content?.reported_at ?? '');
  return Number.isNaN(at) ? '' : ageWords((now - at) / 1000);
}

/**
 * One line for a table cell, of the content report only. It never says a node is fine: a report
 * that names no problem says only that, and how old it is. The kill list is not in the report:
 * the health reasons beside this line speak of it.
 */
export function reportSummary(n: NodeHealth, now: number): string {
  if (n.kind !== 'farm_node') return '—';
  if (!n.content) return 'No content report';
  const troubles = reportTroubles(n.content.report);
  const old = reportAge(n, now);
  const age = old ? ` (${old})` : '';
  return `${troubles.length > 0 ? troubles.join(', ') : 'No content problem reported'}${age}`;
}
