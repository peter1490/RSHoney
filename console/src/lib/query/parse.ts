import type { Comparator, FieldDescriptor, ParsedQuery, QueryError, QueryNode } from './types';

/** Upper bound on query length accepted by the parser (characters). */
export const MAX_QUERY_LENGTH = 4096;
const MAX_DEPTH = 32;

export type Token =
  | { type: 'lparen' | 'rparen'; start: number; end: number }
  | { type: 'and' | 'or' | 'not'; start: number; end: number }
  | {
      type: 'term';
      start: number;
      end: number;
      negated: boolean;
      field: string | null;
      fieldStart: number;
      valueStart: number;
      op: Comparator;
      value: string;
      quoted: boolean;
      unterminated: boolean;
    };

function isSpace(ch: string): boolean {
  return ch === ' ' || ch === '\t' || ch === '\n' || ch === '\r';
}

/** Splits a query into tokens. Never throws; unterminated quotes are reported on the token. */
export function tokenize(input: string): Token[] {
  const tokens: Token[] = [];
  const s = input.slice(0, MAX_QUERY_LENGTH);
  let i = 0;
  while (i < s.length) {
    const ch = s[i] ?? '';
    if (isSpace(ch)) {
      i++;
      continue;
    }
    if (ch === '(') {
      tokens.push({ type: 'lparen', start: i, end: i + 1 });
      i++;
      continue;
    }
    if (ch === ')') {
      tokens.push({ type: 'rparen', start: i, end: i + 1 });
      i++;
      continue;
    }
    const start = i;
    let negated = false;
    if (ch === '-' && i + 1 < s.length && !isSpace(s[i + 1] ?? ' ')) {
      negated = true;
      i++;
    }
    const fieldStart = i;
    // Read a bare segment up to space, paren, quote or colon.
    let segment = '';
    while (i < s.length) {
      const c = s[i] ?? '';
      if (isSpace(c) || c === '(' || c === ')' || c === '"' || c === ':') break;
      segment += c;
      i++;
    }
    let field: string | null = null;
    let valueStart = fieldStart;
    if (s[i] === ':' && segment.length > 0) {
      field = segment;
      i++;
      valueStart = i;
      segment = '';
    }
    let op: Comparator = '=';
    if (field !== null) {
      if (s.startsWith('>=', i) || s.startsWith('<=', i)) {
        op = s.slice(i, i + 2) as Comparator;
        i += 2;
      } else if (s[i] === '>' || s[i] === '<') {
        op = s[i] as Comparator;
        i++;
      }
    }
    let value = segment;
    let quoted = false;
    let unterminated = false;
    if (s[i] === '"' && (field !== null || segment.length === 0)) {
      quoted = true;
      i++;
      value = '';
      let closed = false;
      while (i < s.length) {
        const c = s[i] ?? '';
        if (c === '\\' && i + 1 < s.length) {
          value += s[i + 1] ?? '';
          i += 2;
          continue;
        }
        if (c === '"') {
          closed = true;
          i++;
          break;
        }
        value += c;
        i++;
      }
      unterminated = !closed;
    } else if (field !== null) {
      while (i < s.length) {
        const c = s[i] ?? '';
        if (isSpace(c) || c === '(' || c === ')') break;
        value += c;
        i++;
      }
    } else {
      // Bare word: absorb anything else up to a separator (including stray quotes or colons).
      while (i < s.length) {
        const c = s[i] ?? '';
        if (isSpace(c) || c === '(' || c === ')') break;
        value += c;
        i++;
      }
    }
    if (
      field === null &&
      !negated &&
      !quoted &&
      (value === 'AND' || value === 'OR' || value === 'NOT')
    ) {
      tokens.push({ type: value.toLowerCase() as 'and' | 'or' | 'not', start, end: i });
      continue;
    }
    tokens.push({
      type: 'term',
      start,
      end: i,
      negated,
      field,
      fieldStart,
      valueStart,
      op,
      value,
      quoted,
      unterminated,
    });
  }
  return tokens;
}

/**
 * Parses a query. Implicit AND between terms, `OR`, `NOT` / leading `-`, parentheses,
 * `field:value`, `field:"quoted value"`, `field:>=10`, wildcards `*`, CIDR for IP fields.
 * When `fields` is given, unknown fields and invalid values are reported as errors.
 */
export function parseQuery(input: string, fields?: readonly FieldDescriptor[]): ParsedQuery {
  const errors: QueryError[] = [];
  if (input.length > MAX_QUERY_LENGTH) {
    errors.push({
      message: `Query longer than ${MAX_QUERY_LENGTH} characters; the rest is ignored`,
      start: MAX_QUERY_LENGTH,
      end: input.length,
      severity: 'error',
    });
  }
  const tokens = tokenize(input);
  let pos = 0;
  const byName = fields ? new Map(fields.map((f) => [f.name, f])) : null;

  const peek = () => tokens[pos];

  function parseOr(depth: number): QueryNode | null {
    const children: QueryNode[] = [];
    const first = parseAnd(depth);
    if (first) children.push(first);
    while (peek()?.type === 'or') {
      const orTok = tokens[pos];
      pos++;
      const next = parseAnd(depth);
      if (next) children.push(next);
      else if (orTok)
        errors.push({
          message: 'OR needs a term on both sides',
          start: orTok.start,
          end: orTok.end,
          severity: 'error',
        });
    }
    if (children.length === 0) return null;
    return children.length === 1 ? (children[0] ?? null) : { type: 'or', children };
  }

  function parseAnd(depth: number): QueryNode | null {
    const children: QueryNode[] = [];
    for (;;) {
      const t = peek();
      if (!t || t.type === 'or' || t.type === 'rparen') break;
      if (t.type === 'and') {
        pos++;
        continue;
      }
      const node = parseUnary(depth);
      if (node) children.push(node);
    }
    if (children.length === 0) return null;
    return children.length === 1 ? (children[0] ?? null) : { type: 'and', children };
  }

  function parseUnary(depth: number): QueryNode | null {
    const t = peek();
    if (!t) return null;
    if (depth > MAX_DEPTH) {
      errors.push({
        message: 'Query is nested too deeply',
        start: t.start,
        end: t.end,
        severity: 'error',
      });
      pos = tokens.length;
      return null;
    }
    if (t.type === 'not') {
      pos++;
      const child = parseUnary(depth + 1);
      if (!child) {
        errors.push({
          message: 'NOT needs a term after it',
          start: t.start,
          end: t.end,
          severity: 'error',
        });
        return null;
      }
      return { type: 'not', child };
    }
    if (t.type === 'lparen') {
      pos++;
      const inner = parseOr(depth + 1);
      if (peek()?.type === 'rparen') pos++;
      else
        errors.push({
          message: 'Missing closing parenthesis',
          start: t.start,
          end: t.end,
          severity: 'error',
        });
      if (!inner)
        errors.push({
          message: 'Empty parentheses',
          start: t.start,
          end: t.end,
          severity: 'error',
        });
      return inner;
    }
    if (t.type === 'term') {
      pos++;
      return termNode(t);
    }
    // Stray closing parenthesis or keyword in term position.
    pos++;
    errors.push({
      message: `Unexpected "${input.slice(t.start, t.end)}"`,
      start: t.start,
      end: t.end,
      severity: 'error',
    });
    return null;
  }

  function termNode(t: Extract<Token, { type: 'term' }>): QueryNode | null {
    if (t.unterminated)
      errors.push({
        message: 'Unterminated quoted value',
        start: t.start,
        end: t.end,
        severity: 'error',
      });
    if (t.field !== null && t.value.length === 0 && !t.quoted) {
      errors.push({
        message: `No value after "${t.field}:"`,
        start: t.start,
        end: t.end,
        severity: 'error',
      });
      return null;
    }
    if (t.field !== null && byName) {
      const f = byName.get(t.field);
      if (!f)
        errors.push({
          message: `Unknown field "${t.field}"`,
          start: t.fieldStart,
          end: t.valueStart - 1,
          severity: 'error',
        });
      else {
        const problem = validateValue(f, t.op, t.value);
        if (problem)
          errors.push({ message: problem, start: t.valueStart, end: t.end, severity: 'error' });
      }
    }
    const node: QueryNode = {
      type: 'term',
      field: t.field,
      op: t.op,
      value: t.value,
      quoted: t.quoted,
      start: t.start,
      end: t.end,
    };
    return t.negated ? { type: 'not', child: node } : node;
  }

  let ast: QueryNode | null = null;
  const parts: QueryNode[] = [];
  while (pos < tokens.length) {
    const node = parseOr(0);
    if (node) parts.push(node);
    const t = peek();
    if (t?.type === 'rparen') {
      errors.push({
        message: 'Unmatched closing parenthesis',
        start: t.start,
        end: t.end,
        severity: 'error',
      });
      pos++;
    }
  }
  if (parts.length === 1) ast = parts[0] ?? null;
  else if (parts.length > 1) ast = { type: 'and', children: parts };
  return { ast, errors };
}

function validateValue(field: FieldDescriptor, op: Comparator, value: string): string | null {
  if (value === '*') return null;
  switch (field.type) {
    case 'number':
      return Number.isFinite(Number(value)) ? null : `"${field.name}" expects a number`;
    case 'date':
      return Number.isFinite(Date.parse(value))
        ? null
        : `"${field.name}" expects a date (ISO 8601)`;
    case 'boolean':
      return op === '=' && (value === 'true' || value === 'false')
        ? null
        : `"${field.name}" expects true or false`;
    case 'ip':
      if (op !== '=') return `"${field.name}" does not support comparisons`;
      return null;
    default:
      if (op !== '=') return `"${field.name}" does not support comparisons`;
      if (field.values && !value.includes('*') && !field.values.includes(value)) {
        return `"${value}" is not a value of "${field.name}" (${field.values.slice(0, 6).join(', ')}${field.values.length > 6 ? ', …' : ''})`;
      }
      return null;
  }
}

/** Serialises a value for insertion into a query, quoting when needed. */
export function quoteValue(value: string): string {
  if (value.length > 0 && /^[^\s()":]+$/.test(value)) return value;
  return '"' + value.replace(/\\/g, '\\\\').replace(/"/g, '\\"') + '"';
}
