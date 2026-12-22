import type { ModuleRoutes } from '../types';

/** Administration routes (relative to `/admin`). Paths are built with `./paths.ts`. */
const routes: ModuleRoutes = {
  routes: [
    {
      index: true,
      lazy: async () => ({ Component: (await import('./AdminHomePage')).AdminHomePage }),
    },
    {
      path: 'approvals',
      lazy: async () => ({ Component: (await import('./ApprovalsPage')).ApprovalsPage }),
    },
    {
      path: 'approvals/:id',
      lazy: async () => ({ Component: (await import('./ApprovalPage')).ApprovalPage }),
    },
    {
      path: 'changes',
      lazy: async () => ({ Component: (await import('./AdminChangesPage')).AdminChangesPage }),
    },
    {
      path: 'changes/:id',
      lazy: async () => ({ Component: (await import('./AdminChangePage')).AdminChangePage }),
    },
    {
      path: 'api-keys',
      lazy: async () => ({ Component: (await import('./ApiKeysPage')).ApiKeysPage }),
    },
    {
      path: 'api-keys/:id',
      lazy: async () => ({ Component: (await import('./ApiKeyPage')).ApiKeyPage }),
    },
    {
      path: 'audit',
      lazy: async () => ({ Component: (await import('./AuditLogPage')).AuditLogPage }),
    },
    {
      path: 'audit/:id',
      lazy: async () => ({ Component: (await import('./AuditRecordPage')).AuditRecordPage }),
    },
    {
      path: 'grants',
      lazy: async () => ({ Component: (await import('./GrantsPage')).GrantsPage }),
    },
    {
      path: 'grants/:id',
      lazy: async () => ({ Component: (await import('./GrantsPage')).GrantPage }),
    },
    {
      path: 'integrations',
      lazy: async () => ({ Component: (await import('./IntegrationsPage')).IntegrationsPage }),
    },
    {
      path: 'integrations/:id',
      lazy: async () => ({ Component: (await import('./IntegrationsPage')).IntegrationPage }),
    },
    {
      path: 'retention',
      lazy: async () => ({ Component: (await import('./RetentionPage')).RetentionPage }),
    },
    {
      path: 'licences',
      lazy: async () => ({ Component: (await import('./LicencesPage')).LicencesPage }),
    },
    {
      path: 'licences/:id',
      lazy: async () => ({ Component: (await import('./LicencesPage')).LicencePage }),
    },
    {
      path: 'backups',
      lazy: async () => ({ Component: (await import('./BackupsPage')).BackupsPage }),
    },
    {
      path: 'backups/:id',
      lazy: async () => ({ Component: (await import('./BackupsPage')).BackupPage }),
    },
    {
      path: 'sso',
      lazy: async () => ({ Component: (await import('./SsoPage')).SsoPage }),
    },
    {
      path: 'roles',
      lazy: async () => ({ Component: (await import('./RoleMatrixPage')).RoleMatrixPage }),
    },
    {
      path: 'maintenance',
      lazy: async () => ({ Component: (await import('./MaintenancePage')).MaintenancePage }),
    },
  ],
};

export default routes;
