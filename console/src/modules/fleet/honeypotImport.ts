/**
 * Reads the findings of an import as the API takes them. It checks the shape and the count only:
 * what a value may hold is the server's to say, and it names the entry it refuses.
 */

import type { ImportedHoneypotTag } from '@/api/schemas';

export const MAX_IMPORT = 1000;
/** Largest text or file read (the API's own body limit applies after this one). */
export const MAX_IMPORT_CHARS = 1_000_000;

const KEYS = ['address', 'source', 'tag', 'observed_at', 'reference', 'note'];
const REQUIRED = ['address', 'source', 'tag'];

export function parseFindings(
  text: string,
): { items: ImportedHoneypotTag[] } | { problem: string } {
  if (text.length > MAX_IMPORT_CHARS) return { problem: 'Too large.' };
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return { problem: 'Not valid JSON.' };
  }
  const list = Array.isArray(parsed)
    ? parsed
    : typeof parsed === 'object' && parsed !== null
      ? (parsed as { items?: unknown }).items
      : undefined;
  if (!Array.isArray(list)) return { problem: 'Expected a list of findings.' };
  if (list.length === 0 || list.length > MAX_IMPORT)
    return { problem: `Expected 1 to ${MAX_IMPORT} findings.` };
  for (const [i, item] of list.entries()) {
    const at = `Finding ${i + 1}`;
    if (typeof item !== 'object' || item === null || Array.isArray(item))
      return { problem: `${at} is not an object.` };
    const entries = Object.entries(item as Record<string, unknown>);
    const extra = entries.find(([k]) => !KEYS.includes(k));
    if (extra)
      return { problem: `${at} has a member the API does not take: ${extra[0].slice(0, 40)}.` };
    const bad = entries.find(([, v]) => v !== null && typeof v !== 'string');
    if (bad) return { problem: `${at}: ${bad[0]} is not text.` };
    const missing = REQUIRED.find((k) => !(item as Record<string, unknown>)[k]);
    if (missing) return { problem: `${at} has no ${missing}.` };
  }
  return { items: list as ImportedHoneypotTag[] };
}
