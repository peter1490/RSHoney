import type { ReactNode } from 'react';
import { ForbiddenPage } from '@/app/pages/StatusPages';
import { useAuth } from '@/auth';
import { MODULE_BY_ID, moduleVisible } from './registry';
import type { ModuleId } from './types';

/** Role gate for a module route (the backend enforces access; this avoids dead-end pages). */
export function RequireModule({ id, children }: { id: ModuleId; children: ReactNode }) {
  const { user } = useAuth();
  const module = MODULE_BY_ID[id];
  if (!moduleVisible(module, user?.roles ?? [])) return <ForbiddenPage what={module.title} />;
  return <>{children}</>;
}
