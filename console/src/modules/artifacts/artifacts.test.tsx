import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { HOSTILE, discoverModuleMocks } from '@/api/mock';
import type { MockContext } from '@/api/mock/kit';
import { renderApp, testRuntime, testWorld } from '@/test/utils';
import {
  HOSTILE_ARTIFACT,
  NOT_HELD_ARTIFACT,
  artifactSha,
  artifactsMock,
  type CtiMode,
} from './mock';

const world = testWorld();
const hostileSha = artifactSha(world.seed, HOSTILE_ARTIFACT);
const notHeldSha = artifactSha(world.seed, NOT_HELD_ARTIFACT);
/** Held, analysed and run in the sandbox. */
const heldSha = artifactSha(world.seed, 1);

/** The registered mocks with the artifacts mock's CTI connector in another mode. */
function withCti(cti: CtiMode) {
  return discoverModuleMocks().map((m) =>
    m.id === 'artifacts' ? { ...m, factory: artifactsMock({ cti }) } : m,
  );
}

/** As above, with a server that does not serve the partner list: the identifier is typed. */
function withoutPartnerList(cti: CtiMode) {
  return withCti(cti).map((m) =>
    m.id === 'artifacts'
      ? {
          ...m,
          factory: (ctx: MockContext) => {
            const mock = m.factory(ctx);
            const handlers = { ...mock.handlers };
            delete handlers.listShareDestinations;
            return { ...mock, handlers };
          },
        }
      : m,
  );
}

/** Nothing attacker-controlled became markup, a script or a link target. */
function expectInert() {
  expect(document.querySelector('img')).toBeNull();
  expect(document.querySelector('script')).toBeNull();
  expect(document.querySelector('[onerror], [onload], [onclick], [onfocus]')).toBeNull();
  for (const a of document.querySelectorAll('a')) {
    const href = a.getAttribute('href') ?? '';
    expect(href.startsWith('/') || href.startsWith('#'), href).toBe(true);
  }
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe('Artifact list', () => {
  it('lists artifacts and keeps the query in the URL', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: '/artifacts?range=30d' });
    const grid = await screen.findByRole('grid', { name: 'Artifacts' });
    await waitFor(() => expect(within(grid).getAllByRole('row').length).toBeGreaterThan(3));
    await user.type(
      screen.getByRole('combobox', { name: 'Artifact query' }),
      'verdict:malicious{Enter}',
    );
    await waitFor(() => expect(router.state.location.search).toContain('q=verdict'));
    await waitFor(() =>
      expect(within(grid).getAllByRole('row').slice(1).length).toBeGreaterThan(0),
    );
    for (const row of within(grid).getAllByRole('row').slice(1))
      expect(within(row).getByText('Malicious')).toBeInTheDocument();
    const first = within(grid).getAllByRole('row')[1];
    if (!first) throw new Error('no row');
    await user.click(first);
    await waitFor(() =>
      expect(router.state.location.pathname).toMatch(/^\/artifacts\/[0-9a-f]{64}$/),
    );
  });

  it('shows the API’s filter errors', async () => {
    renderApp({ path: '/artifacts?range=30d&q=nope%3A1' });
    const errors = await screen.findByRole('alert', { name: 'Query errors' });
    expect(errors).toHaveTextContent(/nope/);
  });

  it('shows a failure state when the API fails', async () => {
    const runtime = testRuntime();
    const call = runtime.transport.call.bind(runtime.transport) as (
      ...a: unknown[]
    ) => Promise<unknown>;
    vi.spyOn(runtime.transport, 'call').mockImplementation(((id: string, ...rest: unknown[]) =>
      id === 'listArtifacts'
        ? Promise.reject(new Error('network down'))
        : call(id, ...rest)) as typeof runtime.transport.call);
    renderApp({ path: '/artifacts?range=30d', runtime });
    expect(await screen.findByRole('button', { name: 'Retry' })).toBeInTheDocument();
  });
});

describe('Artifact page', () => {
  it('shows hashes and attacker-chosen names as text, with links to sources and actors', async () => {
    renderApp({ path: `/artifacts/${hostileSha}?range=30d` });
    const names = await screen.findByRole('list', { name: 'Names given by the attacker' });
    expect(within(names).getByText(HOSTILE.markup)).toBeInTheDocument();
    expect(within(names).getByText(HOSTILE.bidiFileName)).toBeInTheDocument();
    expect(screen.getByText(hostileSha)).toBeInTheDocument();
    expect(screen.getByText(HOSTILE.attribute)).toBeInTheDocument();
    const sources = screen.getByRole('list', { name: 'Sources that brought it' });
    const actors = within(sources).getAllByRole('link', { name: 'actors using it' })[0];
    expect(actors?.getAttribute('href')).toMatch(/^\/actors\?q=address%3A/);
    expectInert();
  });

  it('shows indicators as text, never as links, with the tab in the URL', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: `/artifacts/${hostileSha}` });
    await user.click(await screen.findByRole('tab', { name: /Indicators/ }));
    await waitFor(() => expect(router.state.location.search).toContain('tab=indicators'));
    const grid = await screen.findByRole('grid', { name: 'Indicators' });
    expect(within(grid).getByText(HOSTILE.scriptUrl)).toBeInTheDocument();
    expect(screen.getByRole('grid', { name: 'Sandbox contacts' })).toBeInTheDocument();
    expectInert();
  });

  it('links sightings to their sessions and decoys', async () => {
    renderApp({ path: `/artifacts/${hostileSha}?tab=sightings` });
    const grid = await screen.findByRole('grid', { name: 'Sightings' });
    const links = within(grid)
      .getAllByRole('link')
      .map((a) => a.getAttribute('href') ?? '');
    expect(links.some((h) => h.startsWith('/sessions/'))).toBe(true);
    expect(within(grid).getAllByText(`http://192.0.2.10/${HOSTILE.bidiFileName}`).length).toBe(1);
    expectInert();
  });

  it('shows the static analysis and the sandbox run', async () => {
    const user = userEvent.setup();
    renderApp({ path: `/artifacts/${heldSha}` });
    await user.click(await screen.findByRole('tab', { name: 'Static analysis' }));
    expect(await screen.findByRole('list', { name: 'Layers' })).toBeInTheDocument();
    expect(screen.getByRole('list', { name: 'Signatures' })).toBeInTheDocument();
    await user.click(screen.getByRole('tab', { name: 'Sandbox' }));
    expect(await screen.findByRole('region', { name: 'Run' })).toBeInTheDocument();
  });

  it('shows a not-found state for an unknown artifact', async () => {
    renderApp({ path: `/artifacts/${'0'.repeat(64)}` });
    expect(await screen.findByText('Not found')).toBeInTheDocument();
  });
});

describe('Safe download', () => {
  it('disables the archive without evidence.download, or when the bytes are not held', async () => {
    renderApp({ path: `/artifacts/${heldSha}`, roles: ['viewer'] });
    const button = await screen.findByRole('button', { name: 'Build an encrypted archive…' });
    expect(button).toBeDisabled();
    expect(button.getAttribute('title')?.length).toBeGreaterThan(0);
  });

  it('says why when the platform does not hold the bytes', async () => {
    renderApp({ path: `/artifacts/${notHeldSha}`, roles: ['analyst'] });
    const button = await screen.findByRole('button', { name: 'Build an encrypted archive…' });
    expect(button).toBeDisabled();
    expect(button).toHaveAttribute(
      'title',
      'The platform does not hold the bytes of this artifact',
    );
  });

  it('builds an encrypted archive with a reason and saves it through downloadObject', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime({ roles: ['analyst'] });
    const fetchFile = vi.spyOn(runtime.transport, 'fetchFile').mockResolvedValue({
      status: 200,
      blob: new Blob(['archive']),
      contentType: 'application/zip',
    });
    vi.spyOn(URL, 'createObjectURL').mockImplementation(() => 'blob:test');
    vi.spyOn(URL, 'revokeObjectURL').mockImplementation(() => undefined);
    // The attachment is saved through a hidden link; jsdom cannot follow it.
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => undefined);
    renderApp({ path: `/artifacts/${heldSha}`, runtime });
    await user.click(await screen.findByRole('button', { name: 'Build an encrypted archive…' }));
    const dialog = await screen.findByRole('dialog', { name: 'Build an encrypted archive?' });
    const confirm = within(dialog).getByRole('button', { name: 'Build the archive' });
    expect(confirm).toBeDisabled();
    await user.type(
      within(dialog).getByRole('textbox', { name: /Reason/ }),
      'Detonation in the offline lab',
    );
    await user.type(within(dialog).getByRole('textbox', { name: /Case reference/ }), 'IR-1');
    await user.click(confirm);
    const notifications = screen.getByRole('region', { name: 'Notifications' });
    expect(await within(notifications).findByText('Archive built')).toBeVisible();
    const ready = await screen.findByText(/Archive ready/);
    expect(ready).toHaveTextContent(/infected/);
    await user.click(screen.getByRole('button', { name: 'Download the archive' }));
    await waitFor(() => expect(fetchFile).toHaveBeenCalledTimes(1));
    const [id, args, accept] = fetchFile.mock.calls[0] ?? [];
    expect(id).toBe('downloadObject');
    expect(accept).toBe('application/octet-stream');
    const archiveSha = (args as { path: { sha256: string } }).path.sha256;
    expect(archiveSha).toMatch(/^[0-9a-f]{64}$/);
    expect(archiveSha).not.toBe(heldSha);
    const list = await screen.findByRole('list', { name: 'Archives built' });
    expect(within(list).getByText(/case IR-1/)).toBeInTheDocument();
  });

  it('shows the API’s field error for an invalid archive password', async () => {
    const user = userEvent.setup();
    renderApp({ path: `/artifacts/${heldSha}`, roles: ['analyst'] });
    await user.click(await screen.findByRole('button', { name: 'Build an encrypted archive…' }));
    const dialog = await screen.findByRole('dialog', { name: 'Build an encrypted archive?' });
    await user.type(within(dialog).getByRole('textbox', { name: /Reason/ }), 'For the lab, case 7');
    await user.click(within(dialog).getByRole('checkbox', { name: /my own archive password/ }));
    await user.type(within(dialog).getByLabelText('Archive password'), 'mot-de-passé');
    await user.click(within(dialog).getByRole('button', { name: 'Build the archive' }));
    expect(await within(dialog).findByText('1 to 128 printable ASCII characters')).toBeVisible();
    expect(screen.queryByText(/Archive ready/)).not.toBeInTheDocument();
  });
});

describe('Sharing', () => {
  async function openShare(user: ReturnType<typeof userEvent.setup>) {
    await user.click(await screen.findByRole('button', { name: 'Share with a CTI partner…' }));
    return screen.findByRole('dialog', { name: 'Share outside the organisation?' });
  }

  it('disables sharing without feeds.publish, with the reason', async () => {
    renderApp({ path: `/artifacts/${heldSha}`, roles: ['detection'] });
    const button = await screen.findByRole('button', { name: 'Share with a CTI partner…' });
    expect(button).toBeDisabled();
    expect(button.getAttribute('title')?.length).toBeGreaterThan(0);
  });

  it('shares with a configured partner after confirmation', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime({ roles: ['analyst'], modules: withCti('enabled') });
    const call = vi.spyOn(runtime.transport, 'call');
    renderApp({ path: `/artifacts/${heldSha}`, runtime });
    const dialog = await openShare(user);
    const partner = await within(dialog).findByRole('combobox', { name: 'Partner' });
    expect(partner).toHaveValue('national-cert');
    await user.type(
      within(dialog).getByRole('textbox', { name: /Reason/ }),
      'New loader family seen on our decoys',
    );
    await user.click(within(dialog).getByRole('button', { name: 'Send to the partner' }));
    const notifications = screen.getByRole('region', { name: 'Notifications' });
    expect(await within(notifications).findByText('Shared with the partner')).toBeVisible();
    const shares = await screen.findByRole('list', { name: 'Shares' });
    expect(within(shares).getByText(/National CERT \(illustrative\)/)).toBeInTheDocument();
    const sent = call.mock.calls.find(([id]) => id === 'shareArtifact');
    expect((sent?.[1] as { ifMatch?: string }).ifMatch).toMatch(/^"/);
  });

  it('disables sharing with the reason when no CTI connector is configured', async () => {
    renderApp({ path: `/artifacts/${heldSha}`, roles: ['analyst'] });
    const banner = await screen.findByRole('alert', { name: 'Not configured on this server' });
    expect(banner).toHaveTextContent(/No CTI connector is configured/);
    const button = screen.getByRole('button', { name: 'Share with a CTI partner…' });
    await waitFor(() => expect(button).toBeDisabled());
    expect(button.getAttribute('title')).toMatch(/nothing would be sent/);
  });

  it('offers only the markings the chosen partner accepts', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime({ roles: ['analyst'], modules: withCti('enabled') });
    renderApp({ path: `/artifacts/${heldSha}`, runtime });
    const dialog = await openShare(user);
    await user.selectOptions(
      await within(dialog).findByRole('combobox', { name: 'Partner' }),
      'sector-isac',
    );
    const marking = within(dialog).getByRole('combobox', { name: 'Marking' });
    expect(
      within(marking)
        .getAllByRole('option')
        .map((o) => o.textContent),
    ).toEqual(['TLP:CLEAR', 'TLP:GREEN']);
  });

  it('refuses a marking the partner does not accept', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime({ roles: ['analyst'], modules: withoutPartnerList('enabled') });
    renderApp({ path: `/artifacts/${heldSha}`, runtime });
    const dialog = await openShare(user);
    await user.type(
      within(dialog).getByRole('textbox', { name: /Partner identifier/ }),
      'sector-isac',
    );
    await user.selectOptions(within(dialog).getByRole('combobox', { name: 'Marking' }), 'amber');
    await user.type(within(dialog).getByRole('textbox', { name: /Reason/ }), 'Seen on the decoys');
    await user.click(within(dialog).getByRole('button', { name: 'Send to the partner' }));
    expect(await within(dialog).findByRole('alert')).toHaveTextContent(/accepts at most TLP green/);
  });
});
