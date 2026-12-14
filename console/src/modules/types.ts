import type { LucideIcon } from 'lucide-react';
import type { Role } from '@/auth';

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
  /** Roles that see it in navigation; omitted = every role. The backend enforces access. */
  roles?: Role[];
  status: 'ready' | 'placeholder';
}
