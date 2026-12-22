import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { CONTRACT_PATH } from '../../../scripts/coverage.mjs';
import type { OperationId } from '../contract';
import {
  listedVariant,
  notConfiguredKey,
  notConfiguredKeyOf,
  NotConfiguredStore,
} from '../notConfigured';
import { ApiError } from '../errors';
import { capabilityList, MOCK_CAPABILITIES } from './capabilities';

const INVENTORY = join(dirname(CONTRACT_PATH), '..', 'crates', 'rsh-api', 'src', 'inventory.rs');

/** The part of `inventory.rs` from `start` to the first line that is only `end`. */
function section(source: string, start: string, end: string): string {
  const from = source.indexOf(start);
  if (from < 0) throw new Error(`no ${start} in inventory.rs`);
  const to = source.indexOf(`\n${end}\n`, from);
  if (to < 0) throw new Error(`${start} does not end`);
  return source.slice(from, to);
}

/** `CAPABILITIES` and `REFUSALS` as the API assembles `listCapabilities` from them. */
function serverCapabilities() {
  const source = readFileSync(INVENTORY, 'utf8').replace(/^\s*\/\/.*$/gm, '');
  const declared = [
    ...section(source, 'capabilities! {', '}').matchAll(
      /([A-Z_]+) = "(\w+)":\s*"((?:[^"\\]|\\[\s\S])*)";/g,
    ),
  ].map(([, constant = '', id = '', detail = '']) => ({
    constant,
    id,
    // A backslash at the end of a line joins it to the next without the indentation.
    detail: detail.replace(/\\\n\s*/g, ''),
  }));

  const table = section(source, 'pub const REFUSALS', '];');
  const refusals = [...table.matchAll(/\(\s*([A-Z_]+),\s*&\[([^\]]*)\],?\s*\)/g)].map(
    ([, constant = '', body = '']) => ({
      constant,
      operations: [
        ...body.matchAll(/(?:all|only)\(\s*"(\w+)"(?:,\s*"([\w.]+)",\s*"([\w.]+)")?,?\s*\)/g),
      ].map(([, operation_id = '', field, value]) =>
        field && value ? { operation_id, variant: { field, value } } : { operation_id },
      ),
    }),
  );
  const written = table.match(/\b(all|only)\(/g)?.length ?? 0;
  const read = refusals.reduce((n, r) => n + r.operations.length, 0);
  if (read !== written) throw new Error(`read ${read} of ${written} refusals`);

  return declared.map((c) => ({
    id: c.id,
    detail: c.detail,
    operations: refusals.filter((r) => r.constant === c.constant).flatMap((r) => r.operations),
  }));
}

describe('the mock’s capability list', () => {
  it('has the API’s capabilities, texts and operations, in its order', () => {
    const server = serverCapabilities();
    expect(server.length).toBeGreaterThan(10);
    expect(
      Object.entries(MOCK_CAPABILITIES).map(([id, c]) => ({
        id,
        detail: c.detail,
        operations: c.operations,
      })),
    ).toEqual(server);
  });

  it('says of a missing capability that it is not configured, and of the others that they are', () => {
    const list = capabilityList(new Set(['backups']));
    expect(list.capabilities.filter((c) => !c.configured).map((c) => c.id)).toEqual(['backups']);
  });
});

describe('the variants of the list', () => {
  /** A request of the variant, as a call site sends it. */
  const request = (field: string, value: string) => {
    switch (field) {
      case 'action':
        return { path: { id: 's', action: value } };
      case 'kind':
        return { body: { kind: value } };
      case 'change.kind':
        return { body: { change: { kind: value } } };
      case 'forward_audit':
        return { body: { forward_audit: true } };
      case 'recipients':
        return { body: { recipients: ['group:soc'] } };
      default:
        throw new Error(`a request field the console does not know: ${field}`);
    }
  };
  /** An execution names a request, not its kind: the pages ask by kind instead. */
  const byKind = new Set(['executeApproval', 'executeAdminChange']);

  it('name the same requests as the calls the console makes', () => {
    const variants = capabilityList(new Set()).capabilities.flatMap((c) =>
      c.operations.flatMap((o) => (o.variant ? [{ ...o, variant: o.variant }] : [])),
    );
    expect(variants.length).toBeGreaterThan(5);
    for (const o of variants) {
      if (byKind.has(o.operation_id)) continue;
      const id = o.operation_id as OperationId;
      expect(notConfiguredKeyOf(id, request(o.variant.field, o.variant.value))).toBe(
        notConfiguredKey(id, listedVariant(o.variant)),
      );
    }
  });
});

const refusal = (detail: string) =>
  new ApiError({
    status: 501,
    code: 'not_configured',
    title: 'Not configured',
    detail,
    capability: 'backups',
    operationId: 'startBackup',
  });

describe('the store of refusals', () => {
  it('answers from the list, for the listed variant only', () => {
    const store = new NotConfiguredStore();
    store.setList(capabilityList(new Set(['session_control', 'audit_forwarding'])));
    expect(store.get('runSessionAction:hand_over_to_twin')?.capability).toBe('session_control');
    expect(store.get('runSessionAction:watch')).toBeNull();
    expect(store.get('runSessionAction')).toBeNull();
    expect(store.get('createIntegration:forward_audit')?.detail).toMatch(/would not be sent/);
    expect(store.get('createIntegration')).toBeNull();
    expect(store.get('resetAuditForwarding')).not.toBeNull();
  });

  it('keeps what the list says when a learned refusal is forgotten, and reads again', () => {
    const store = new NotConfiguredStore();
    let reads = 0;
    store.onReread(() => (reads += 1));
    store.setList(capabilityList(new Set(['backups'])));
    store.record('replaceRetention', {}, refusal('learned'));
    expect(reads).toBe(1);
    store.forget(['replaceRetention', 'startBackup']);
    expect(store.get('replaceRetention')).toBeNull();
    expect(store.get('startBackup')?.capability).toBe('backups');
    expect(reads).toBe(2);
  });

  it('drops what the list says when there is no list any more', () => {
    const store = new NotConfiguredStore();
    store.setList(capabilityList(new Set(['backups'])));
    store.setList(null);
    expect(store.get('startBackup')).toBeNull();
  });

  it('asks for the list again once for a refusal it has not heard', () => {
    const store = new NotConfiguredStore();
    let reads = 0;
    store.onReread(() => (reads += 1));
    store.record('startBackup', {}, refusal('the same words'));
    store.record('startBackup', {}, refusal('the same words'));
    store.record('startBackup', {}, new Error('something else'));
    expect(reads).toBe(1);
  });
});
