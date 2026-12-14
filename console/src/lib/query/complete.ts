import { quoteValue, tokenize } from './parse';
import type { FieldDescriptor } from './types';

export interface CompletionContext {
  kind: 'field' | 'value';
  /** Field whose values are being completed (value context). */
  field: string | null;
  /** Text typed so far for the part being completed. */
  prefix: string;
  /** Range of the query text that a suggestion replaces. */
  replaceStart: number;
  replaceEnd: number;
}

/** Works out what is being typed at `cursor`. */
export function completionContext(query: string, cursor: number): CompletionContext {
  const tokens = tokenize(query);
  for (const t of tokens) {
    if (t.type !== 'term') continue;
    if (cursor < t.start || cursor > t.end) continue;
    if (t.field !== null && cursor >= t.valueStart) {
      let prefixStart = t.valueStart;
      const raw = query.slice(t.valueStart, cursor);
      const opMatch = /^(>=|<=|>|<)/.exec(raw);
      if (opMatch) prefixStart += opMatch[0].length;
      const typed = query.slice(prefixStart, cursor).replace(/^"/, '');
      return {
        kind: 'value',
        field: t.field,
        prefix: typed,
        replaceStart: prefixStart,
        replaceEnd: t.end,
      };
    }
    return {
      kind: 'field',
      field: null,
      prefix: query.slice(t.fieldStart, cursor),
      replaceStart: t.fieldStart,
      replaceEnd: t.field !== null ? t.valueStart - 1 : t.end,
    };
  }
  return { kind: 'field', field: null, prefix: '', replaceStart: cursor, replaceEnd: cursor };
}

export interface Suggestion {
  /** Text inserted in place of the replaced range. */
  insert: string;
  label: string;
  detail?: string;
  kind: 'field' | 'value' | 'keyword';
}

/** Suggestions for a context, from the field catalog and optional extra values. */
export function suggest(
  ctx: CompletionContext,
  fields: readonly FieldDescriptor[],
  extraValues: readonly string[] = [],
  limit = 12,
): Suggestion[] {
  const p = ctx.prefix.toLowerCase();
  if (ctx.kind === 'field') {
    const starts: Suggestion[] = [];
    const contains: Suggestion[] = [];
    for (const f of fields) {
      const name = f.name.toLowerCase();
      const s: Suggestion = {
        insert: `${f.name}:`,
        label: f.name,
        detail: f.description,
        kind: 'field',
      };
      if (name.startsWith(p) || name.split('.').some((part) => part.startsWith(p))) starts.push(s);
      else if (p.length > 1 && name.includes(p)) contains.push(s);
    }
    const out = [...starts, ...contains];
    if (p.length > 0) {
      for (const kw of ['AND', 'OR', 'NOT']) {
        if (kw.toLowerCase().startsWith(p) && kw.toLowerCase() !== p)
          out.push({ insert: `${kw} `, label: kw, kind: 'keyword' });
      }
    }
    return out.slice(0, limit);
  }
  const field = fields.find((f) => f.name === ctx.field);
  const values = new Set<string>([...(field?.values ?? []), ...extraValues]);
  if (field?.type === 'boolean') {
    values.add('true');
    values.add('false');
  }
  const out: Suggestion[] = [];
  for (const v of values) {
    if (v.toLowerCase().startsWith(p) || (p.length > 0 && v.toLowerCase().includes(p))) {
      out.push({ insert: `${quoteValue(v)} `, label: v, kind: 'value' });
    }
    if (out.length >= limit) break;
  }
  return out;
}

/** Applies a suggestion; returns the new query and caret position. */
export function applySuggestion(
  query: string,
  ctx: CompletionContext,
  s: Suggestion,
): { query: string; cursor: number } {
  const before = query.slice(0, ctx.replaceStart);
  let after = query.slice(ctx.replaceEnd);
  if (s.kind === 'field' && after.startsWith(':')) after = after.slice(1);
  if (s.insert.endsWith(' ') && after.startsWith(' ')) after = after.slice(1);
  const next = before + s.insert + after;
  return { query: next, cursor: before.length + s.insert.length };
}
