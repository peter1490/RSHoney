/**
 * Module discovery: every `src/modules/<id>/routes.tsx` is found at build time, so adding or
 * finishing a module needs no edit outside its folder. Every module of the registry must have
 * one: a registry entry without pages fails at start-up (and in the tests), never a dead end.
 */

import { MODULE_BY_ID, MODULES } from './registry';
import type { ModuleId, ModuleRoutes } from './types';

/** `./<id>/routes.tsx` → module id, or null for a path that is not a module folder. */
export function moduleIdOf(path: string, file: 'routes.tsx' | 'mock.ts'): ModuleId | null {
  const m = new RegExp(`(?:^|/)modules/([a-z][a-z0-9-]*)/${file.replace('.', '\\.')}$`).exec(path);
  const id = m?.[1];
  return id && Object.prototype.hasOwnProperty.call(MODULE_BY_ID, id) ? (id as ModuleId) : null;
}

const found = import.meta.glob<ModuleRoutes>('./*/routes.tsx', { eager: true, import: 'default' });

/** Routes contributed by module folders, by module id. */
export const MODULE_ROUTES: Partial<Record<ModuleId, ModuleRoutes>> = {};
for (const [path, routes] of Object.entries(found)) {
  const id = moduleIdOf(path.replace(/^\.\//, 'modules/'), 'routes.tsx');
  if (!id) throw new Error(`${path}: folder is not a module id of the registry`);
  MODULE_ROUTES[id] = routes;
}

const missing = MODULES.filter((m) => !MODULE_ROUTES[m.id]).map((m) => m.id);
if (missing.length > 0)
  throw new Error(`modules without pages (no routes.tsx): ${missing.join(', ')}`);
