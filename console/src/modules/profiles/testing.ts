/**
 * UNVERIFIED — not captured from a reference system.
 *
 * Test-only stand-in for the three fleet reads the profile pages depend on (`getProfileVersion`,
 * `listDecoys`, `getDecoy`), answered from the profiles mock's own state so a promotion or a
 * vuln-pack change sends the tag the profiles mock checks. Profiles tests replace the fleet mock
 * with it; the application uses the fleet module's real mock (same entity-tag formula).
 */

import { defineMock, listPage, problem, type ListSpec } from '@/api/mock/kit';
import { discoverModuleMocks, type MockModule } from '@/api/mock';
import type { SuccessBody } from '@/api';
import type { FieldCatalog, FieldDef } from '@/api/schemas';

import { decoyView, profilesState, versionView } from './fixtures';

type DecoyView = SuccessBody<'getDecoy'>;

const f = (name: string, type: FieldDef['type'], sortable = false): FieldDef => ({
  name,
  type,
  description: name,
  sortable,
  exported: true,
});

const DECOYS: FieldCatalog = {
  operation_id: 'listDecoys',
  default_sort: 'name',
  time_field: null,
  fields: [
    f('id', 'keyword', true),
    f('name', 'text', true),
    f('profile', 'keyword'),
    f('lifecycle', 'keyword', true),
  ],
};

const DECOY_SPEC: ListSpec<DecoyView> = {
  catalog: DECOYS,
  fields: {
    id: (v) => v.id,
    name: (v) => v.spec.name ?? v.id,
    profile: (v) => v.spec.profiles.map((p) => p.profile),
    lifecycle: (v) => v.spec.lifecycle,
  },
  freeText: (v) => [v.spec.name ?? ''],
  id: (v) => v.id,
};

export const fleetStub: MockModule = {
  id: 'fleet',
  apiModules: ['fleet'],
  factory: defineMock((ctx) => {
    const state = profilesState(ctx);
    return {
      catalogs: { listDecoys: DECOYS },
      handlers: {
        getProfileVersion: (req) => {
          const rec = state.versions.get(req.path.id);
          const view = rec ? versionView(rec) : null;
          if (!view) problem('not_found', 'no such profile version');
          return { status: 200, body: view, etag: view.meta.etag };
        },
        listDecoys: (req) => listPage(req, [...state.decoys.values()].map(decoyView), DECOY_SPEC),
        getDecoy: (req) => {
          const rec = state.decoys.get(req.path.id);
          if (!rec) problem('not_found', 'no such decoy');
          const view = decoyView(rec);
          return { status: 200, body: view, etag: view.meta.etag };
        },
      },
    };
  }),
};

/** Every discovered module mock, with the fleet mock replaced by the stub. */
export function profilesTestModules(): MockModule[] {
  return [...discoverModuleMocks().filter((m) => m.id !== 'fleet'), fleetStub];
}
