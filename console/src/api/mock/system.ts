/**
 * Mock of the `system` API module: sign-in discovery, the caller's identity, the role matrix,
 * field catalogs (from the module mocks) and health. Owned by the core, not by a module.
 */

import { ROLE_MATRIX, ROLES } from '../generated/meta';
import type { Mode, Role } from '../schemas';
import { defineMock, problem } from './kit';
import { whoAmIFor } from './mockTransport';

export default defineMock((ctx) => ({
  handlers: {
    getHealth: () => ({ status: 200, body: { status: 'ok' } }),
    // The mock's lab worker called a minute ago, where there is a lab at all.
    getLabPresence: () => {
      const there = ctx.hasCapability('lab_replay');
      return {
        status: 200,
        body: {
          connected: there,
          last_seen: there ? new Date(ctx.now - 60_000).toISOString() : null,
        },
      };
    },
    getReadiness: () => ({
      status: 200,
      body: { status: 'ready', checks: [] },
    }),
    getAuthConfig: () => ({
      status: 200,
      body: {
        api_base: '/api/v1',
        api_key_prefix: 'rshk_',
        audiences: ['rshoney-api'],
        console_client_id: 'rsh-console',
        cli_client_id: 'rsh-cli',
        discovery_url: null,
        issuer: null,
        groups_claim: 'groups',
        node_credential_prefix: 'rshn_',
        openapi: '/api/v1/openapi.json',
        role_mapping: ROLES.map((role) => ({ group: `rsh-${role}`, role })),
        scopes: ['openid', 'profile', 'email', 'groups'],
      },
    }),
    whoAmI: (req) => {
      if (!req.principal) problem('unauthenticated', 'Sign in to continue.');
      return { status: 200, body: whoAmIFor(req.principal, ctx.now) };
    },
    getRoleMatrix: () => ({
      status: 200,
      body: ROLE_MATRIX.map((row) => ({
        permission: row.permission,
        capability: row.capability,
        roles: (Object.entries(row.roles) as [Role, Mode][]).map(([role, mode]) => ({
          role,
          mode,
        })),
      })),
    }),
    getListFields: (req) => {
      const catalog = ctx.catalogs().get(req.path.operation_id);
      if (!catalog) problem('not_found', `no field catalog for ${req.path.operation_id}`);
      return { status: 200, body: catalog };
    },
  },
}));
