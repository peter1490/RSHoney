import type { ReactNode } from 'react';
import { ForbiddenPage } from '@/app/pages/StatusPages';
import { useAuth } from '@/auth';
import { MODULE_BY_ID, moduleVisible } from './registry';
import type { ModuleId } from './types';

/** Permission gate for a module route (the API enforces access; this avoids dead-end pages). */
export function RequireModule({ id, children }: { id: ModuleId; children: ReactNode }) {
  const { decide } = useAuth();
  const module = MODULE_BY_ID[id];
  if (!moduleVisible(module, (p) => decide(p).allowed))
    return <ForbiddenPage what={module.title} />;
  return <>{children}</>;
}
