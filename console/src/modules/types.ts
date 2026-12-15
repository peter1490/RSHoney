import type { LucideIcon } from 'lucide-react';
import type { RouteObject } from 'react-router';
import type { ApiModule } from '@/api/contract';
import type { Permission } from '@/api/schemas';

export const MODULE_GROUPS = [
  'operate',
  'investigate',
  'intelligence',
  'deception',
  'administer',
] as const;
export type ModuleGroup = (typeof MODULE_GROUPS)[number];

export const MODULE_GROUP_LABEL: Record<ModuleGroup, string> = {
  operate: 'Operate',
  investigate: 'Investigate',
  intelligence: 'Intelligence',
  deception: 'Deception',
  administer: 'Administer',
};

export type ModuleId =
  | 'overview'
  | 'live'
  | 'alerting'
  | 'sessions'
  | 'actors'
  | 'artifacts'
  | 'cases'
  | 'exploits'
  | 'credentials'
  | 'sharing'
  | 'reports'
  | 'honeytokens'
  | 'fleet'
  | 'world'
  | 'profiles'
  | 'admin';

/** One console module (docs/05 §2). */
export interface ModuleDef {
  id: ModuleId;
  title: string;
  group: ModuleGroup;
  /** Route path of the module's landing page. */
  path: string;
  icon: LucideIcon;
  /** One-line purpose, shown on placeholder pages and in the command palette. */
  summary: string;
  /** Planned features, from docs/05. */
  features: string[];
  /** Section of docs/05 that specifies it. */
  docRef: string;
  /**
   * API modules (contract tags) whose operations the module's `mock.ts` may answer and whose
   * queries a mutation of the module invalidates by default.
   */
  apiModules: readonly ApiModule[];
  /**
   * Shown to callers holding any of these permissions (per `whoAmI`); omitted = everyone signed
   * in. The API enforces access on every operation; this only avoids dead-end pages.
   */
  permissions?: readonly Permission[];
}

/** Derived: a module with a `routes.tsx` is live; the others are routed to a placeholder. */
export type ModuleStatus = 'live' | 'placeholder';

/**
 * Default export of `src/modules/<id>/routes.tsx`. Routes are relative to the module's path
 * (`index: true` is its landing page); pages should be `lazy` so each module is its own chunk.
 */
export interface ModuleRoutes {
  routes: RouteObject[];
}
