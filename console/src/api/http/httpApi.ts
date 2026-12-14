/**
 * HTTP implementation of `ApiClient` — the seam for the real backend.
 *
 * ASSUMED endpoint paths: the backend's OpenAPI description does not exist yet. Each method maps
 * to one REST call so that, once types are generated, only the paths and the response mapping in
 * this file change. Authentication: requests send cookies (backend-for-frontend session, see
 * CONTRIBUTING.md, "Authentication"); a bearer token can be added via `getAccessToken`.
 */

import { ApiError, type ApiClient } from '../client';
import type { SessionSearchParams, TimeWindow } from '../types';

export interface HttpApiOptions {
  baseUrl: string;
  fetchImpl?: typeof fetch;
  /** Returns a bearer token, when the deployment uses tokens rather than a session cookie. */
  getAccessToken?: () => Promise<string | null>;
}

export function createHttpApi(options: HttpApiOptions): ApiClient {
  const base = options.baseUrl.replace(/\/$/, '');
  const doFetch =
    options.fetchImpl ?? ((input: RequestInfo | URL, init?: RequestInit) => fetch(input, init));

  async function request(
    method: string,
    path: string,
    query?: Record<string, string | number | boolean | undefined>,
    body?: unknown,
  ): Promise<Response> {
    const url = new URL(base + path, window.location.origin);
    for (const [k, v] of Object.entries(query ?? {}))
      if (v !== undefined) url.searchParams.set(k, String(v));
    const headers: Record<string, string> = { Accept: 'application/json' };
    const token = options.getAccessToken ? await options.getAccessToken() : null;
    if (token) headers.Authorization = `Bearer ${token}`;
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const res = await doFetch(url, {
      method,
      headers,
      credentials: 'same-origin',
      body: body === undefined ? null : JSON.stringify(body),
    });
    if (!res.ok) {
      let message = `${method} ${path} failed with ${res.status}`;
      try {
        const problem = (await res.json()) as { title?: string; detail?: string };
        message = problem.detail ?? problem.title ?? message;
      } catch {
        // not a problem+json body
      }
      throw new ApiError(res.status, message);
    }
    return res;
  }
  const json = async <T>(
    method: string,
    path: string,
    query?: Record<string, string | number | boolean | undefined>,
    body?: unknown,
  ): Promise<T> => (await request(method, path, query, body)).json() as Promise<T>;
  const win = (w: TimeWindow) => ({
    from: new Date(w.from).toISOString(),
    to: new Date(w.to).toISOString(),
  });
  const enc = encodeURIComponent;

  return {
    kind: 'http',
    getOverview: (w) => json('GET', '/overview', win(w)),
    getSearchFields: (dataset) => json('GET', `/search/${dataset}/fields`),
    searchSessions: (p: SessionSearchParams) =>
      json('GET', '/sessions', {
        q: p.query,
        ...win(p),
        sort: p.sort ? `${p.sort.direction === 'desc' ? '-' : ''}${p.sort.field}` : undefined,
        limit: p.limit,
        include_collapsed: p.includeCollapsed,
      }),
    getSession: (id) => json('GET', `/sessions/${enc(id)}`),
    getObject: async (sha256) =>
      new Uint8Array(await (await request('GET', `/objects/${enc(sha256)}`)).arrayBuffer()),
    performSessionAction: (id, action) =>
      json('POST', `/sessions/${enc(id)}/actions/${enc(action)}`),
    listSavedSearches: (scope) => json('GET', '/saved-searches', { scope }),
    createSavedSearch: (input) => json('POST', '/saved-searches', undefined, input),
    deleteSavedSearch: async (id) => {
      await request('DELETE', `/saved-searches/${enc(id)}`);
    },
    globalSearch: (term) => json('GET', '/search', { q: term }),
    listDecoys: () => json('GET', '/decoys'),
    getDecoy: (id) => json('GET', `/decoys/${enc(id)}`),
    listActors: () => json('GET', '/actors'),
    getActor: (id) => json('GET', `/actors/${enc(id)}`),
    listArtifacts: () => json('GET', '/artifacts'),
    getArtifact: (sha256) => json('GET', `/artifacts/${enc(sha256)}`),
    listCredentialAttempts: (w) => json('GET', '/credentials/attempts', win(w)),
    listAlerts: (w) => json('GET', '/alerts', win(w)),
    listHoneytokens: () => json('GET', '/honeytokens'),
    listTokenTrips: (w) => json('GET', '/honeytokens/trips', win(w)),
  };
}
