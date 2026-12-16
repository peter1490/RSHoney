/**
 * Routes of the cases module, built on `paths.cases`. Other modules open a case "with an item"
 * through `casePaths.withItem` (W1, W3): the cases list then offers to open a new case with that
 * item or to attach it to an existing one.
 */

import type { CaseItemKind } from '@/api/schemas';
import { paths } from '@/app/paths';

const enc = encodeURIComponent;

/** Kinds that name an object (notes are written in the case). */
export const ATTACHABLE_KINDS = ['alert', 'session', 'artifact', 'token_trip'] as const;
export type AttachableKind = (typeof ATTACHABLE_KINDS)[number];

/** An item named in the URL (`attach=<kind>:<ref>`). */
export interface AttachTarget {
  kind: AttachableKind;
  ref: string;
}

/** Longest reference the API accepts (`check_ref`). */
const MAX_REF = 128;

export const casePaths = {
  list: paths.cases,
  /** One case; `tab` is `items`, `timeline` or `evidence`. */
  case: (id: string, tab?: string) => `${paths.cases}/${enc(id)}${tab ? `?tab=${enc(tab)}` : ''}`,
  /** One evidence export of a case. */
  evidenceExport: (id: string, exportId: string) =>
    `${paths.cases}/${enc(id)}?tab=evidence&export=${enc(exportId)}`,
  /** The cases list offering to open a new case with this item, or to attach it to one. */
  withItem: (kind: AttachableKind, ref: string) => `${paths.cases}?attach=${enc(`${kind}:${ref}`)}`,
  /** One case offering to attach this item. */
  caseWithItem: (id: string, kind: AttachableKind, ref: string) =>
    `${paths.cases}/${enc(id)}?attach=${enc(`${kind}:${ref}`)}`,
} as const;

/** Parses `attach=<kind>:<ref>`; anything else (unknown kind, empty or long ref) is ignored. */
export function parseAttach(raw: string | null | undefined): AttachTarget | null {
  if (!raw) return null;
  const i = raw.indexOf(':');
  if (i <= 0) return null;
  const kind = raw.slice(0, i);
  const ref = raw.slice(i + 1).trim();
  if (!(ATTACHABLE_KINDS as readonly string[]).includes(kind)) return null;
  if (ref.length === 0 || ref.length > MAX_REF) return null;
  return { kind: kind as CaseItemKind as AttachableKind, ref };
}
