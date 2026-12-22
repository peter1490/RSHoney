/**
 * Entry point of the mock: builds the world and a mock transport from the module mocks found in
 * `src/modules/<id>/mock.ts` (plus the core's `system` mock). Each module mock may only answer
 * operations of its registry entry's `apiModules`; two answers for one operation are an error.
 *
 * Imported dynamically, and only when `import.meta.env.PROD` is false, so production bundles do
 * not contain it (checked by `build/productionGuard.ts`).
 */

import { moduleIdOf } from '@/modules/discovery';
import { MODULE_BY_ID } from '@/modules/registry';
import type { ModuleMockFactory } from './kit';
import {
  createMockTransportFrom,
  type MockModule,
  type MockTransport,
  type MockTransportOptions,
} from './mockTransport';
import system from './system';
import { createWorld, type WorldOptions } from './world';

export type { MockFault, MockPrincipal } from './kit';
export type { MockModule, MockTransport, MockTransportOptions } from './mockTransport';
export { MOCK_TRANSPORT_MARKER, createMockTransportFrom, whoAmIFor } from './mockTransport';
export { createWorld, type World, type WorldOptions } from './world';
export { MOCK_CAPABILITIES, type MockCapability } from './capabilities';
export { HOSTILE, HOSTILE_VALUES } from './hostile';
export { illustrativeDocument, serveObject, type MockObject, type MockObjects } from './objects';

const found = import.meta.glob<ModuleMockFactory>('../../modules/*/mock.ts', {
  eager: true,
  import: 'default',
});

/** The module mocks found in module folders, with the API modules each may answer. */
export function discoverModuleMocks(): MockModule[] {
  const modules: MockModule[] = [{ id: 'core', apiModules: ['system'], factory: system }];
  for (const [path, factory] of Object.entries(found)) {
    const id = moduleIdOf(path, 'mock.ts');
    if (!id) throw new Error(`${path}: folder is not a module id of the registry`);
    modules.push({ id, apiModules: MODULE_BY_ID[id].apiModules, factory });
  }
  return modules;
}

export interface CreateMockOptions
  extends WorldOptions, Omit<MockTransportOptions, 'world' | 'modules'> {
  /** Replace the discovered module mocks (tests of the mock itself). */
  modules?: readonly MockModule[];
}

export function createMockTransport(options: CreateMockOptions): MockTransport {
  const { seed, now, sessions, modules, ...rest } = options;
  return createMockTransportFrom({
    ...rest,
    world: createWorld({ seed, now, sessions }),
    modules: modules ?? discoverModuleMocks(),
  });
}
