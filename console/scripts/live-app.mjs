// What the live checks take from the console's own sources, loaded through Vite (the aliases and
// `?raw` imports resolve as they do in the application): its route table, the operations of the
// contract and the validator of its answers. Also the reader of the API for identifiers.

import { fileURLToPath } from 'node:url';
import { createServer } from 'vite';

const ROOT = fileURLToPath(new URL('..', import.meta.url));

/** An origin on this machine, or an error: the checks send a sign-in and a development key. */
export function loopback(value) {
  const url = new URL(value);
  if (!['127.0.0.1', 'localhost', '[::1]'].includes(url.hostname))
    throw new Error(`${value}: the live checks talk to this machine only`);
  return url.origin;
}

/** `{ routes, operations, validator }` of the console. */
export async function loadConsole() {
  const server = await createServer({
    root: ROOT,
    appType: 'custom',
    logLevel: 'error',
    server: { middlewareMode: true, hmr: false, ws: false },
  });
  try {
    const { buildRoutes } = await server.ssrLoadModule('/src/app/routes.tsx');
    const { OPERATIONS } = await server.ssrLoadModule('/src/api/contract.ts');
    const { createContractValidator } = await server.ssrLoadModule('/src/api/mock/validator.ts');
    const routes = [];
    const walk = (list, base) => {
      for (const route of list) {
        const path = !route.path
          ? base
          : route.path.startsWith('/')
            ? route.path
            : `${base.replace(/\/$/, '')}/${route.path}`;
        if (route.children) walk(route.children, path);
        else routes.push(path || '/');
      }
    };
    walk(buildRoutes(), '');
    const operations = Object.entries(OPERATIONS)
      .map(([id, meta]) => ({
        id,
        method: meta.method,
        params: (meta.path.match(/\{/g) ?? []).length,
        pattern: new RegExp(`^${meta.path.replace(/\{[^}]+\}/g, '[^/]+')}$`),
      }))
      // A literal segment wins over a parameter (`/credentials/honey` over `/{id}`).
      .sort((a, b) => a.params - b.params);
    return { routes: [...new Set(routes)], operations, validator: createContractValidator() };
  } finally {
    await server.close();
  }
}

/** The operation a request calls, or null. */
export function OPERATION_OF(operations, method, pathname) {
  return operations.find((o) => o.method === method && o.pattern.test(pathname))?.id ?? null;
}

/** Reads the API with the development key: identifiers and states, never a change. */
export function apiReader(origin, key) {
  const get = async (path) => {
    const res = await fetch(`${origin}${path}`, { headers: { authorization: `Bearer ${key}` } });
    const body = await res.json().catch(() => null);
    return { status: res.status, body };
  };
  return {
    get,
    /** The first page of a list, or nothing when the key may not read it. */
    async items(path, limit = 200) {
      const sep = path.includes('?') ? '&' : '?';
      const { status, body } = await get(`${path}${sep}limit=${limit}`);
      return status === 200 && Array.isArray(body?.items) ? body.items : [];
    },
  };
}
