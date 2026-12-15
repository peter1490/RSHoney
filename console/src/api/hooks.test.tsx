import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { act, render, renderHook, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import type { ReactNode } from 'react';
import { createMemoryRouter, Link, RouterProvider } from 'react-router';
import { describe, expect, it, vi } from 'vitest';
import { OPERATIONS, type OperationMeta } from './contract';
import { useDownloadHref } from './download';
import { ApiError } from './errors';
import {
  apiQueryKey,
  queryRetryDelay,
  shouldRetryQuery,
  useApiMutation,
  useSecretMutation,
} from './hooks';
import { SECRET_OPERATIONS } from './secrets';
import type { Transport } from './transport';
import { TransportProvider } from './TransportProvider';
import contractText from './generated/contract.json?raw';
import schemasText from './generated/schemas.ts?raw';

const SECRET = 'clear-text-password-SECRET';

function fakeTransport(call: Transport['call'], fetchFile?: Transport['fetchFile']): Transport {
  return {
    kind: 'mock',
    call,
    fetchFile:
      fetchFile ??
      (async () => {
        throw new Error('no files');
      }),
  };
}

function renderRoutes(
  transport: Transport,
  element: ReactNode,
  client = new QueryClient({ defaultOptions: { mutations: { retry: 3 }, queries: { retry: 3 } } }),
) {
  const router = createMemoryRouter(
    [
      { path: '/', element },
      { path: '/elsewhere', element: <p>Elsewhere</p> },
    ],
    { initialEntries: ['/'] },
  );
  render(
    <QueryClientProvider client={client}>
      <TransportProvider transport={transport}>
        <RouterProvider router={router} />
      </TransportProvider>
    </QueryClientProvider>,
  );
  return { router, client };
}

describe('mutations', () => {
  it('are never retried, even when the failure is transient and the client would retry', async () => {
    const call = vi.fn(async () => {
      throw new ApiError({ status: 503, code: 'unavailable', title: 'Unavailable' });
    }) as unknown as Transport['call'];
    function Block() {
      const m = useApiMutation('runSessionAction');
      return (
        <button
          type="button"
          onClick={() =>
            m
              .mutateAsync({
                path: { id: 'ses_0000000000000000000000000z', action: 'block_source' },
                body: { reason: 'r' },
              })
              .catch(() => undefined)
          }
        >
          {m.isError ? 'failed' : 'block'}
        </button>
      );
    }
    renderRoutes(fakeTransport(call), <Block />);
    await userEvent.click(screen.getByRole('button', { name: 'block' }));
    expect(await screen.findByRole('button', { name: 'failed' })).toBeInTheDocument();
    expect(call).toHaveBeenCalledTimes(1);
  });

  it('refuse reads and secret operations', () => {
    const client = new QueryClient();
    const wrapper = ({ children }: { children: ReactNode }) => (
      <QueryClientProvider client={client}>
        <TransportProvider transport={fakeTransport(vi.fn() as never)}>
          {children}
        </TransportProvider>
      </QueryClientProvider>
    );
    expect(() =>
      renderHook(() => useApiMutation('getSession' as 'runSessionAction'), { wrapper }),
    ).toThrow(/is a read/);
    expect(() =>
      renderHook(() => useApiMutation('revealCredentialSecret' as 'runSessionAction'), { wrapper }),
    ).toThrow(/useSecretMutation/);
  });

  it('reads retry only transient failures, at most twice, honouring Retry-After', () => {
    const transient = new ApiError({
      status: 429,
      code: 'rate_limited',
      title: 'x',
      retryAfterSeconds: 4,
    });
    const final = new ApiError({ status: 403, code: 'forbidden', title: 'x' });
    expect(shouldRetryQuery(0, transient)).toBe(true);
    expect(shouldRetryQuery(2, transient)).toBe(false);
    expect(shouldRetryQuery(0, final)).toBe(false);
    expect(queryRetryDelay(1, transient)).toBe(4000);
    expect(apiQueryKey('getSession', { path: { id: 'a' } })).toEqual(
      apiQueryKey('getSession', { path: { id: 'a' } }),
    );
  });
});

describe('secrets', () => {
  it('lists exactly the operations whose success response carries a secret', () => {
    // A success schema described as shown once, revealed, or "with its secret" (contract wording).
    const contract = JSON.parse(contractText) as {
      operations: Record<string, { responses: Record<string, { $ref?: string } | null> }>;
    };
    // Schema descriptions survive as doc comments in the generated types.
    const docs = new Map<string, string>();
    for (const m of schemasText.matchAll(/\/\*\*((?:(?!\*\/)[\s\S])*)\*\/\nexport type (\w+) =/g))
      docs.set(m[2] ?? '', m[1] ?? '');
    expect(docs.size).toBeGreaterThan(100);
    const found = new Set<string>();
    for (const [id, op] of Object.entries(contract.operations))
      for (const [status, schema] of Object.entries(op.responses)) {
        const name = schema?.$ref?.split('/').pop() ?? '';
        const description = docs.get(name) ?? '';
        if (status.startsWith('2') && /\bonce\b|\breveal|with its secret/i.test(description))
          found.add(id);
      }
    expect([...found].sort()).toEqual([...SECRET_OPERATIONS].sort());
    for (const id of SECRET_OPERATIONS)
      expect((OPERATIONS[id] as OperationMeta).method).not.toBe('GET');
  });

  it('holds a revealed secret in memory only and drops it on navigation', async () => {
    const user = userEvent.setup();
    const call = vi.fn(async () => ({
      status: 200,
      body: { secret: SECRET },
      etag: null,
    })) as unknown as Transport['call'];
    function Reveal() {
      const r = useSecretMutation('revealCredentialSecret');
      const body = r.result?.body as { secret?: string } | undefined;
      return (
        <div>
          <button
            type="button"
            onClick={() => void r.reveal({ path: { id: 'cra_0000000000000000000000000z' } })}
          >
            reveal
          </button>
          <output>{body?.secret ?? 'hidden'}</output>
          <Link to="/elsewhere">go</Link>
        </div>
      );
    }
    const { router, client } = renderRoutes(fakeTransport(call), <Reveal />);
    await user.click(screen.getByRole('button', { name: 'reveal' }));
    expect(await screen.findByText(SECRET)).toBeInTheDocument();
    const cached = JSON.stringify([
      client
        .getQueryCache()
        .getAll()
        .map((q) => q.state.data),
      client
        .getMutationCache()
        .getAll()
        .map((m) => m.state.data),
    ]);
    expect(cached).not.toContain(SECRET);
    for (const store of [window.localStorage, window.sessionStorage])
      for (let i = 0; i < store.length; i++)
        expect(store.getItem(store.key(i) ?? '')).not.toContain(SECRET);
    expect(`${router.state.location.pathname}${router.state.location.search}`).not.toContain(
      SECRET,
    );
    await user.click(screen.getByRole('link', { name: 'go' }));
    expect(await screen.findByText('Elsewhere')).toBeInTheDocument();
    await act(async () => {
      await router.navigate(-1);
    });
    expect(await screen.findByText('hidden')).toBeInTheDocument();
    expect(screen.queryByText(SECRET)).not.toBeInTheDocument();
  });
});

describe('downloads', () => {
  it('fetch only API download operations and save them as inert attachments', async () => {
    const fetchFile = vi.fn(async () => ({
      status: 200,
      blob: new Blob(['<html><script>alert(1)</script>'], { type: 'text/html' }),
      contentType: 'text/html',
    })) as unknown as Transport['fetchFile'];
    const created: Blob[] = [];
    const createObjectURL = vi.spyOn(URL, 'createObjectURL').mockImplementation((b) => {
      created.push(b as Blob);
      return 'blob:mock';
    });
    const clicks: HTMLAnchorElement[] = [];
    const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (
      this: HTMLAnchorElement,
    ) {
      clicks.push(this);
    });
    const results: string[] = [];
    function Get({ href }: { href: string }) {
      const download = useDownloadHref();
      return (
        <button
          type="button"
          onClick={() =>
            download(href, '../../evil‮txt.exe').then(
              () => results.push('ok'),
              (e: unknown) => results.push(String(e)),
            )
          }
        >
          {href}
        </button>
      );
    }
    const sha = 'a'.repeat(64);
    renderRoutes(
      fakeTransport(vi.fn() as never, fetchFile),
      <>
        <Get href={`/api/v1/objects/${sha}`} />
        <Get href="/api/v1/sessions/ses_0000000000000000000000000z/replay?kind=http" />
        <Get href="https://evil.example/api/v1/objects/x" />
      </>,
    );
    for (const b of screen.getAllByRole('button')) await userEvent.click(b);
    await waitFor(() => expect(results).toHaveLength(3));
    expect(fetchFile).toHaveBeenCalledTimes(1);
    expect(fetchFile).toHaveBeenCalledWith(
      'downloadObject',
      { path: { sha256: sha } },
      'application/octet-stream',
    );
    expect(results.filter((r) => r === 'ok')).toHaveLength(1);
    expect(created).toHaveLength(1);
    expect(created[0]?.type).toBe('application/octet-stream');
    const name = clicks[0]?.download ?? '';
    expect(name).toMatch(/^[A-Za-z0-9_][A-Za-z0-9._-]*$/);
    expect(name).not.toContain('/');
    expect(name).not.toContain('\u202E');
    expect(clicks[0]?.target).toBe('');
    createObjectURL.mockRestore();
    click.mockRestore();
  });
});
