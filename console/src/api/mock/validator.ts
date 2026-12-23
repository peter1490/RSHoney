/**
 * Validates mock traffic against the contract (`generated/contract.json`): request parameters
 * and bodies are refused the way the API refuses them, and every mock answer is checked against
 * its operation's response schema. Development and tests only.
 */

import Ajv2020, { type ErrorObject, type ValidateFunction } from 'ajv/dist/2020';
import contractText from '../generated/contract.json?raw';
import type { FieldProblem } from '../schemas';

interface ParamSpec {
  required: boolean;
  schema: unknown;
}
interface OperationSchemas {
  path: Record<string, ParamSpec>;
  query: Record<string, ParamSpec>;
  header: Record<string, ParamSpec>;
  body: unknown;
  responses: Record<string, unknown>;
}
interface ContractFile {
  sha256: string;
  document: { $id: string; components: { schemas: Record<string, unknown> } };
  operations: Record<string, OperationSchemas>;
}

let parsed: ContractFile | null = null;
export function contractFile(): ContractFile {
  parsed ??= JSON.parse(contractText) as ContractFile;
  return parsed;
}

const DATE_TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?(Z|[+-]\d{2}:\d{2})$/i;

function isIpv4(s: string): boolean {
  const parts = s.split('.');
  return (
    parts.length === 4 &&
    parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) <= 255 && (p === '0' || !p.startsWith('0')))
  );
}

function isIpv6(s: string): boolean {
  if (!/^[0-9a-f:.]+$/i.test(s) || !s.includes(':')) return false;
  const halves = s.split('::');
  if (halves.length > 2) return false;
  const groups = (h: string) => (h === '' ? [] : h.split(':'));
  const all = halves.flatMap(groups);
  const last = all[all.length - 1];
  const v4 = last !== undefined && last.includes('.');
  if (v4 && !isIpv4(last)) return false;
  const hex = v4 ? all.slice(0, -1) : all;
  if (!hex.every((g) => /^[0-9a-f]{1,4}$/i.test(g))) return false;
  const count = hex.length + (v4 ? 2 : 0);
  return halves.length === 2 ? count < 8 : count === 8;
}

const uint = (max: number) => ({
  type: 'number' as const,
  validate: (n: number) => Number.isInteger(n) && n >= 0 && n <= max,
});

function createAjv(): Ajv2020 {
  const ajv = new Ajv2020({ strict: false, allErrors: true, validateFormats: true });
  ajv.addFormat('date-time', (s: string) => DATE_TIME.test(s) && !Number.isNaN(Date.parse(s)));
  ajv.addFormat('ip', (s: string) => isIpv4(s) || isIpv6(s));
  ajv.addFormat('uint', uint(Number.MAX_SAFE_INTEGER));
  ajv.addFormat('uint8', uint(255));
  ajv.addFormat('uint16', uint(65535));
  ajv.addFormat('uint32', uint(4294967295));
  ajv.addFormat('uint64', uint(Number.MAX_SAFE_INTEGER));
  ajv.addFormat('int8', {
    type: 'number',
    validate: (n: number) => Number.isInteger(n) && n >= -128 && n <= 127,
  });
  ajv.addFormat('int64', { type: 'number', validate: (n: number) => Number.isSafeInteger(n) });
  ajv.addFormat('double', { type: 'number', validate: (n: number) => Number.isFinite(n) });
  ajv.addSchema(contractFile().document);
  return ajv;
}

function describe(errors: ErrorObject[] | null | undefined): string[] {
  return (errors ?? [])
    .slice(0, 20)
    .map((e) => `${e.instancePath || '(root)'} ${e.message ?? 'is invalid'}`);
}

export interface ContractValidator {
  /** Problems of path, query or header parameters (unknown, missing, or not matching). */
  params(
    operationId: string,
    location: 'path' | 'query' | 'header',
    values: Record<string, unknown>,
  ): FieldProblem[];
  /** Problems of a JSON body. */
  body(operationId: string, body: unknown): FieldProblem[];
  /** Messages describing why a success body does not match the declared schema (empty: valid). */
  response(operationId: string, status: number, body: unknown): string[];
}

export function createContractValidator(): ContractValidator {
  const ajv = createAjv();
  const cache = new Map<string, ValidateFunction>();
  const ops = contractFile().operations;
  const compiled = (key: string, schema: unknown): ValidateFunction => {
    let fn = cache.get(key);
    if (!fn) {
      fn = ajv.compile(schema as object);
      cache.set(key, fn);
    }
    return fn;
  };
  const opOf = (id: string): OperationSchemas => {
    const op = ops[id];
    if (!op) throw new Error(`Unknown operation ${id}`);
    return op;
  };

  return {
    params(operationId, location, values) {
      const specs = opOf(operationId)[location];
      const problems: FieldProblem[] = [];
      for (const [name, value] of Object.entries(values)) {
        if (value === undefined) continue;
        const spec = specs[name];
        if (!spec) {
          problems.push({ location, field: name, message: `unknown ${location} parameter` });
          continue;
        }
        const fn = compiled(`${operationId}:${location}:${name}`, spec.schema);
        if (!fn(value))
          problems.push({ location, field: name, message: describe(fn.errors).join('; ') });
      }
      for (const [name, spec] of Object.entries(specs)) {
        if (location === 'header') continue;
        if (spec.required && (values[name] === undefined || values[name] === null))
          problems.push({ location, field: name, message: 'required' });
      }
      return problems;
    },
    body(operationId, body) {
      const schema = opOf(operationId).body;
      if (schema === null || schema === undefined) return [];
      const fn = compiled(`${operationId}:body`, schema);
      if (fn(body)) return [];
      return (fn.errors ?? []).slice(0, 20).map((e) => ({
        location: 'body' as const,
        field: e.instancePath.replace(/^\//, '').replace(/\//g, '.'),
        message: e.message ?? 'is invalid',
      }));
    },
    response(operationId, status, body) {
      const schema = opOf(operationId).responses[String(status)];
      if (schema === undefined) return [`status ${status} is not a declared success response`];
      if (schema === null)
        return body === undefined || body instanceof Blob ? [] : ['expected no JSON body'];
      const fn = compiled(`${operationId}:response:${status}`, schema);
      return fn(body) ? [] : describe(fn.errors);
    },
  };
}
