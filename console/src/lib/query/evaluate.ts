import type { FieldType, QueryNode } from './types';

export type FieldValue = string | number | boolean | null | undefined;

export interface FieldAccessor<T> {
  type: FieldType;
  get: (record: T) => FieldValue | readonly FieldValue[];
}

export interface QuerySchema<T> {
  fields: Record<string, FieldAccessor<T>>;
  /** Values searched by bare words. */
  freeText: (record: T) => readonly string[];
}

/** Compiles an AST into a predicate. A null AST matches everything. */
export function compileQuery<T>(
  ast: QueryNode | null,
  schema: QuerySchema<T>,
): (record: T) => boolean {
  if (!ast) return () => true;
  return compileNode(ast, schema);
}

function compileNode<T>(node: QueryNode, schema: QuerySchema<T>): (record: T) => boolean {
  switch (node.type) {
    case 'and': {
      const parts = node.children.map((c) => compileNode(c, schema));
      return (r) => parts.every((p) => p(r));
    }
    case 'or': {
      const parts = node.children.map((c) => compileNode(c, schema));
      return (r) => parts.some((p) => p(r));
    }
    case 'not': {
      const inner = compileNode(node.child, schema);
      return (r) => !inner(r);
    }
    case 'term': {
      if (node.field === null) {
        const needle = node.value.toLowerCase();
        const glob = needle.includes('*') ? globToRegExp(needle, false) : null;
        return (r) =>
          schema.freeText(r).some((t) => (glob ? glob.test(t) : t.toLowerCase().includes(needle)));
      }
      const accessor = schema.fields[node.field];
      if (!accessor) return () => false;
      const matcher = valueMatcher(accessor.type, node.op, node.value);
      return (r) => {
        const v = accessor.get(r);
        if (Array.isArray(v)) return v.some((x) => matcher(x as FieldValue));
        return matcher(v as FieldValue);
      };
    }
  }
}

function globToRegExp(pattern: string, anchored = true): RegExp {
  const escaped = pattern.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*');
  return new RegExp(anchored ? `^${escaped}$` : escaped, 'i');
}

function compare(op: string, a: number, b: number): boolean {
  switch (op) {
    case '>':
      return a > b;
    case '>=':
      return a >= b;
    case '<':
      return a < b;
    case '<=':
      return a <= b;
    default:
      return a === b;
  }
}

function valueMatcher(type: FieldType, op: string, value: string): (v: FieldValue) => boolean {
  if (value === '*') return (v) => v !== null && v !== undefined && v !== '';
  switch (type) {
    case 'number': {
      const n = Number(value);
      return (v) => typeof v === 'number' && compare(op, v, n);
    }
    case 'date': {
      const t = Date.parse(value);
      return (v) => {
        const x = typeof v === 'number' ? v : typeof v === 'string' ? Date.parse(v) : NaN;
        return Number.isFinite(x) && compare(op, x, t);
      };
    }
    case 'boolean': {
      const b = value === 'true';
      return (v) => v === b;
    }
    case 'ip': {
      const cidr = parseCidr(value);
      if (cidr) return (v) => typeof v === 'string' && inCidr(v, cidr);
      if (value.includes('*')) {
        const re = globToRegExp(value);
        return (v) => typeof v === 'string' && re.test(v);
      }
      const lower = value.toLowerCase();
      return (v) => typeof v === 'string' && v.toLowerCase() === lower;
    }
    case 'text': {
      const re = value.includes('*') ? globToRegExp(value, false) : null;
      const lower = value.toLowerCase();
      return (v) => typeof v === 'string' && (re ? re.test(v) : v.toLowerCase().includes(lower));
    }
    case 'keyword':
    default: {
      const re = value.includes('*') ? globToRegExp(value) : null;
      const lower = value.toLowerCase();
      return (v) => {
        if (v === null || v === undefined) return false;
        const s = String(v);
        return re ? re.test(s) : s.toLowerCase() === lower;
      };
    }
  }
}

interface Cidr {
  base: number;
  mask: number;
}

export function parseIpv4(ip: string): number | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let n = 0;
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return null;
    const v = Number(p);
    if (v > 255) return null;
    n = n * 256 + v;
  }
  return n >>> 0;
}

function parseCidr(value: string): Cidr | null {
  const m = /^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/.exec(value);
  if (!m) return null;
  const base = parseIpv4(m[1] ?? '');
  const bits = Number(m[2]);
  if (base === null || bits > 32) return null;
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
  return { base: (base & mask) >>> 0, mask };
}

function inCidr(ip: string, cidr: Cidr): boolean {
  const n = parseIpv4(ip);
  return n !== null && (n & cidr.mask) >>> 0 === cidr.base;
}
