import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from '@/api/errors';
import { HOSTILE, discoverModuleMocks } from '@/api/mock';
import type * as S from '@/api/schemas';
import { answerWith } from '@/test/answers';
import { renderApp, testRuntime, testWorld, type TestRuntime } from '@/test/utils';
import { unescapeExcerpt } from './escapes';
import { profilesTestModules } from './testing';

type Role = S.Role;

function runtimeFor(roles: Role[] = ['deception'], name = 'Test User'): TestRuntime {
  return testRuntime({ roles, name, modules: profilesTestModules() });
}

/** Nothing attacker-controlled became markup, a script or a link target. */
function expectInert() {
  expect(document.querySelector('img')).toBeNull();
  expect(document.querySelector('script')).toBeNull();
  expect(document.querySelector('iframe, object, embed')).toBeNull();
  expect(document.querySelector('[onerror], [onload]')).toBeNull();
  for (const a of document.querySelectorAll('a')) {
    const href = a.getAttribute('href') ?? '';
    expect(href.startsWith('/') || href.startsWith('#'), href).toBe(true);
  }
}

async function misses(rt: TestRuntime): Promise<S.MissView[]> {
  const r = await rt.transport.call('listMisses', { query: { limit: 500 } });
  return r.body.items;
}

async function profileOf(rt: TestRuntime, name: string): Promise<S.ProfileSummary> {
  const r = await rt.transport.call('listProfiles', { query: { limit: 500 } });
  const p = r.body.items.find((x) => x.name === name);
  if (!p) throw new Error(`no profile ${name}`);
  return p;
}

/** A profile name bound to world decoys (its fleet version runs on them). */
function boundProfile(): string {
  const d = testWorld().decoys[0];
  if (!d) throw new Error('no decoy');
  return d.profile.slice(0, d.profile.indexOf('@'));
}

describe('Profile studio registry', () => {
  it('renders the registry from the API and opens a profile, keeping the query in the URL', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: '/profiles?q=name%3Acisco-asa', runtime: runtimeFor() });
    const grid = await screen.findByRole('grid', { name: 'Profiles' });
    await waitFor(() => expect(within(grid).getAllByRole('row')).toHaveLength(2));
    await user.click(within(grid).getByText('cisco-asa'));
    await waitFor(() => expect(router.state.location.pathname).toBe('/profiles/cisco-asa'));
    expect(await screen.findByRole('table', { name: 'Versions' })).toBeInTheDocument();
  });

  it('keeps the view and the miss filter in the URL', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: '/profiles', runtime: runtimeFor() });
    await user.click(await screen.findByRole('tab', { name: 'Miss queue' }));
    await waitFor(() => expect(router.state.location.search).toContain('view=misses'));
    await user.selectOptions(screen.getByRole('combobox', { name: 'Miss state' }), 'closed');
    await waitFor(() => expect(router.state.location.search).toContain('ms=closed'));
    const grid = await screen.findByRole('grid', { name: 'Misses' });
    await waitFor(() => expect(within(grid).getAllByRole('row').length).toBeGreaterThan(1));
    for (const row of within(grid).getAllByRole('row').slice(1))
      expect(row).toHaveTextContent(/Closed/);
  });

  it('says the studio is not available when the API module is not there', async () => {
    const runtime = testRuntime({
      roles: ['deception'],
      modules: discoverModuleMocks().filter((m) => m.id !== 'profiles'),
    });
    renderApp({ path: '/profiles', runtime });
    expect(await screen.findAllByText(/not available yet/i)).not.toHaveLength(0);
  });

  it('lists the corpora with their lint state', async () => {
    renderApp({ path: '/profiles?view=corpora', runtime: runtimeFor(['viewer']) });
    const grid = await screen.findByRole('grid', { name: 'Probe corpora' });
    await waitFor(() => expect(within(grid).getAllByRole('row').length).toBeGreaterThan(1));
    expectInert();
  });
});

describe('Miss queue', () => {
  it('disables replay and close for a role without deception.manage, with the reason', async () => {
    const rt = runtimeFor(['viewer']);
    const open = (await misses(rt)).find((m) => m.status === 'open' && m.request.request_sha256);
    if (!open) throw new Error('no open miss');
    renderApp({ path: `/profiles?view=misses&miss=${open.id}`, runtime: rt });
    const replay = await screen.findByRole('button', { name: 'Replay in lab' });
    expect(replay).toBeDisabled();
    expect(replay.getAttribute('title')).toMatch(/\S/);
    expect(screen.getByRole('button', { name: 'Close miss' })).toBeDisabled();
  });

  it('queues a lab replay and shows the 202 record', async () => {
    const user = userEvent.setup();
    const rt = runtimeFor();
    const open = (await misses(rt)).find((m) => m.status === 'open' && m.request.request_sha256);
    if (!open) throw new Error('no open miss');
    renderApp({ path: `/profiles?view=misses&miss=${open.id}`, runtime: rt });
    await user.click(await screen.findByRole('button', { name: 'Replay in lab' }));
    const record = await screen.findByRole('status', { name: 'Queued replay' });
    expect(record).toHaveTextContent(/Replay queued: job lrp_/);
    expect(record).toHaveTextContent(/Nothing is replayed yet/);
    expect(record).toHaveTextContent(/waits until a worker takes it/);
  });

  it('explains a replay the API refuses (already queued by someone else)', async () => {
    const user = userEvent.setup();
    const rt = runtimeFor();
    const open = (await misses(rt)).find((m) => m.status === 'open' && m.request.request_sha256);
    if (!open) throw new Error('no open miss');
    renderApp({ path: `/profiles?view=misses&miss=${open.id}`, runtime: rt });
    const button = await screen.findByRole('button', { name: 'Replay in lab' });
    await rt.transport.call('replayMiss', { path: { id: open.id }, body: { reference: null } });
    await user.click(button);
    expect(await screen.findByText(/^Replay refused\./)).toBeInTheDocument();
  });

  it('closes a miss as fixed by another version, sending its tag', async () => {
    const user = userEvent.setup();
    const rt = runtimeFor();
    const open = (await misses(rt)).find((m) => m.status === 'open');
    if (!open) throw new Error('no open miss');
    renderApp({ path: `/profiles?view=misses&miss=${open.id}`, runtime: rt });
    await user.click(await screen.findByRole('button', { name: 'Close miss' }));
    const dialog = await screen.findByRole('dialog', { name: 'Close this miss?' });
    const versions = within(dialog).getByRole('combobox', { name: 'Version that answers it' });
    await waitFor(() => expect(within(versions).getAllByRole('option').length).toBeGreaterThan(1));
    const option = within(versions).getAllByRole('option')[1];
    await user.selectOptions(versions, option?.getAttribute('value') ?? '');
    await user.click(within(dialog).getByRole('button', { name: 'Close miss' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    const after = (await misses(rt)).find((m) => m.id === open.id);
    expect(after?.status).toBe('closed');
    expect(after?.closure?.resolution).toBe('fixed');
  });

  it('refuses to close a miss that changed since it was read (412)', async () => {
    const user = userEvent.setup();
    const rt = runtimeFor();
    const open = (await misses(rt)).find((m) => m.status === 'open' && m.request.request_sha256);
    if (!open) throw new Error('no open miss');
    renderApp({ path: `/profiles?view=misses&miss=${open.id}`, runtime: rt });
    await user.click(await screen.findByRole('button', { name: 'Close miss' }));
    const dialog = await screen.findByRole('dialog', { name: 'Close this miss?' });
    await user.selectOptions(
      within(dialog).getByRole('combobox', { name: 'Resolution' }),
      'accepted',
    );
    await rt.transport.call('replayMiss', { path: { id: open.id }, body: { reference: null } });
    await user.click(within(dialog).getByRole('button', { name: 'Close miss' }));
    expect(await within(dialog).findByRole('alert')).toHaveTextContent(
      /changed since it was loaded/,
    );
  });

  it('renders a hostile request as text', async () => {
    const rt = runtimeFor();
    const hostile = (await misses(rt)).find((m) => m.request.target === HOSTILE.markup);
    if (!hostile) throw new Error('no hostile miss');
    renderApp({ path: `/profiles?view=misses&miss=${hostile.id}`, runtime: rt });
    expect(await screen.findByText(HOSTILE.markup)).toBeInTheDocument();
    expect(screen.getByLabelText('Request excerpt (escaped)')).toHaveTextContent(/Set-Cookie/);
    expectInert();
  });
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe('Profile page', () => {
  it('shows reference bytes beside decoy bytes, hostile bytes as text', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({
      path: '/profiles/cisco-asa?tab=diff&version=9.16.4%2Br2',
      runtime: runtimeFor(['viewer']),
    });
    const probes = await screen.findByRole('table', { name: 'Probes' });
    expect(within(probes).getAllByText('Differs').length).toBeGreaterThan(0);
    const buttons = within(probes).getAllByRole('button');
    const last = buttons[buttons.length - 1];
    if (!last) throw new Error('no probe');
    await user.click(last);
    await waitFor(() => expect(router.state.location.search).toContain('probe='));
    const decoy = await screen.findAllByLabelText('Decoy bytes (escaped)');
    expect(decoy.some((p) => p.textContent?.includes('<img src=x'))).toBe(true);
    expectInert();
    await user.click(screen.getByRole('checkbox', { name: 'Only probes that differ' }));
    await waitFor(() => expect(router.state.location.search).toContain('failed=1'));
    await waitFor(() =>
      expect(
        within(screen.getByRole('table', { name: 'Probes' })).queryByText('Matches'),
      ).toBeNull(),
    );
  });

  it('says there is no median of closing times, rather than reading for ever', async () => {
    const rt = runtimeFor(['viewer']);
    const scorecard = (
      await rt.transport.call('getFidelityScorecard', { path: { name: 'cisco-asa' } })
    ).body;
    answerWith(rt, 'getFidelityScorecard', () => ({
      ...scorecard,
      misses: { ...scorecard.misses, median_hours_to_close: null },
    }));
    renderApp({ path: '/profiles/cisco-asa', runtime: rt });
    const tiles = await screen.findByRole('region', { name: 'Misses of this profile' });
    const tile = within(tiles).getByText('Median hours to close').parentElement;
    expect(tile).toHaveTextContent('—');
    expect(tile).toHaveTextContent('No miss has been closed');
  });

  it('says that a version has no comparison yet, without an error', async () => {
    const rt = runtimeFor(['viewer']);
    const real = rt.transport.call.bind(rt.transport) as unknown as (
      ...args: unknown[]
    ) => Promise<unknown>;
    vi.spyOn(rt.transport, 'call').mockImplementation((async (...args: unknown[]) => {
      if (args[0] === 'getProfileDiff')
        throw new ApiError({
          status: 404,
          code: 'not_found',
          title: 'No such object or route.',
          detail: 'no such diff',
        });
      return real(...args);
    }) as unknown as typeof rt.transport.call);
    renderApp({ path: '/profiles/cisco-asa?tab=diff', runtime: rt });
    expect(await screen.findByText('No comparison with the reference yet')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Retry' })).toBeNull();
  });

  it.each([
    ['of nothing compared', { total: 0, passed: 0, failed: 0, ratio: 0 }, 0],
    ['with probes left out', { total: 5, passed: 5, failed: 0, ratio: 1 }, 2],
  ])('does not paint a comparison green %s', async (_, parity, left) => {
    const rt = runtimeFor(['viewer']);
    const real = rt.transport.call.bind(rt.transport) as unknown as (
      ...args: unknown[]
    ) => Promise<{ body: unknown }>;
    vi.spyOn(rt.transport, 'call').mockImplementation((async (...args: unknown[]) => {
      const res = await real(...args);
      if (args[0] !== 'getProfileDiff') return res;
      const body = res.body as S.ProfileDiff;
      return { ...res, body: { ...body, byte_parity: parity, not_reported: left } };
    }) as unknown as typeof rt.transport.call);
    renderApp({ path: '/profiles/cisco-asa?tab=diff&version=9.16.4%2Br2', runtime: rt });
    const summary = await screen.findByText(/measured 20/);
    expect(summary).toHaveAttribute('data-tone', 'neutral');
    if (parity.total === 0) expect(summary).toHaveTextContent('no probe was compared');
  });

  it('disables promotion for a role without deception.manage, with the reason', async () => {
    renderApp({ path: '/profiles/cisco-asa?tab=release', runtime: runtimeFor(['analyst']) });
    const button = await screen.findByRole('button', {
      name: /^Promote to canary.*: cisco-asa@9\.16\.4\+lab1$/,
    });
    expect(button).toBeDisabled();
    expect(button.getAttribute('title')).toMatch(/\S/);
  });

  it('promotes a version whose gate passed, after showing the gate result', async () => {
    const user = userEvent.setup();
    const rt = runtimeFor();
    renderApp({ path: '/profiles/cisco-asa?tab=release', runtime: rt });
    await user.click(
      await screen.findByRole('button', {
        name: /^Promote to canary.*: cisco-asa@9\.16\.4\+lab1$/,
      }),
    );
    const dialog = await screen.findByRole('dialog', {
      name: 'Promote cisco-asa@9.16.4+lab1 to canary?',
    });
    expect(within(dialog).getByText(/nothing blocks this promotion/)).toBeInTheDocument();
    const promote = within(dialog).getByRole('button', { name: 'Promote to canary' });
    await waitFor(() => expect(promote).toBeEnabled());
    await user.click(promote);
    expect(await screen.findByText('cisco-asa@9.16.4+lab1 promoted to canary')).toBeInTheDocument();
    const p = await profileOf(rt, 'cisco-asa');
    expect(p.versions.find((v) => v.profile === 'cisco-asa@9.16.4+lab1')?.channel).toBe('canary');
  });

  it('calls a bundle the registry does not know unknown, never unsigned', async () => {
    const user = userEvent.setup();
    const rt = runtimeFor();
    const card = await rt.transport.call('getFidelityScorecard', {
      path: { name: 'microsoft-iis' },
    });
    const unknown = card.body.versions.find((v) => v.profile === 'microsoft-iis@10.0+new');
    // What the server sends for it: not measured, with why, and no signature at all.
    expect(unknown?.gate).toEqual({
      status: 'not_measured',
      reasons: ['the profile registry does not know this bundle'],
    });
    expect(unknown?.signature ?? null).toBeNull();
    renderApp({ path: '/profiles/microsoft-iis?tab=release', runtime: rt });
    const row = await screen.findByRole('listitem', { name: 'microsoft-iis@10.0+new' });
    await within(row).findByText('Signature unknown');
    await user.click(
      within(row).getByRole('button', { name: /^Promote to canary.*: microsoft-iis@10\.0\+new$/ }),
    );
    const dialog = await screen.findByRole('dialog');
    expect(dialog).toHaveTextContent(
      'The gate and the signature of this bundle are not known: the profile registry does not know this bundle',
    );
    expect(dialog).not.toHaveTextContent('The bundle is not signed');
  });

  it('explains a final refusal and offers no control to bypass it', async () => {
    const user = userEvent.setup();
    renderApp({ path: '/profiles/ivanti-ics?tab=release', runtime: runtimeFor(['admin']) });
    await user.click(
      await screen.findByRole('button', {
        name: /^Promote to canary.*: ivanti-ics@22\.4R2\+lab1$/,
      }),
    );
    const dialog = await screen.findByRole('dialog');
    expect(within(dialog).getByRole('alert')).toHaveTextContent(/cannot be promoted/);
    expect(
      within(dialog).queryByRole('button', { name: /Promote to|Request gate override/ }),
    ).toBeNull();
  });

  it('files a gate override for a failed gate; a second person executes it, never the first', async () => {
    const user = userEvent.setup();
    const rt = runtimeFor(['deception'], 'First Person');
    const { router } = renderApp({ path: '/profiles/cisco-asa?tab=release', runtime: rt });
    await user.click(
      await screen.findByRole('button', { name: /^Promote to fleet.*: cisco-asa@9\.16\.4\+r2$/ }),
    );
    const dialog = await screen.findByRole('dialog');
    expect(within(dialog).getByText(/The fidelity gate failed/)).toBeInTheDocument();
    const request = within(dialog).getByRole('button', { name: 'Request gate override' });
    expect(request).toBeDisabled();
    await user.type(
      within(dialog).getByRole('textbox', { name: 'Why the gate must be overridden' }),
      'Timing regression is lab noise; canary sessions look normal.',
    );
    await waitFor(() => expect(request).toBeEnabled());
    await user.click(request);
    const record = await within(dialog).findByRole('status');
    expect(record).toHaveTextContent(/Gate override apv_/);
    const id = /apv_[A-Za-z0-9]+/.exec(record.textContent ?? '')?.[0] ?? '';
    const link = `/profiles/cisco-asa?tab=release&version=9.16.4%2Br2&to=fleet&override=${id}`;

    // The requester cannot execute their own request.
    await user.click(within(dialog).getByRole('button', { name: 'Done' }));
    const card = screen.getByRole('listitem', { name: 'cisco-asa@9.16.4+r2' });
    await waitFor(() =>
      expect(within(card).getByLabelText(/Latest gate override of/)).toHaveTextContent(
        /requested by \S+.*, waiting for a second person until/,
      ),
    );
    await router.navigate(link);
    await waitFor(() =>
      expect(screen.getByRole('group', { name: 'The request' })).toHaveTextContent(
        /Requested by .*Timing regression is lab noise/,
      ),
    );
    await user.click(await screen.findByRole('button', { name: 'Approve and promote' }));
    expect(
      await screen.findByText(/a second person must approve and execute it/),
    ).toBeInTheDocument();

    // A second person executes it.
    await rt.auth.signIn({ identity: { name: 'Second Person', roles: ['deception'], grants: [] } });
    await router.navigate('/');
    await router.navigate(link);
    await user.click(await screen.findByRole('button', { name: 'Approve and promote' }));
    expect(await screen.findByText('cisco-asa@9.16.4+r2 promoted to fleet')).toBeInTheDocument();
    const p = await profileOf(rt, 'cisco-asa');
    expect(p.fleet).toBe('9.16.4+r2');
    // The version says it got there through an override, and what that bypassed.
    const promoted = await screen.findByRole('listitem', { name: 'cisco-asa@9.16.4+r2' });
    await waitFor(() =>
      expect(within(promoted).getByLabelText(/Latest gate override of/)).toHaveTextContent(
        /Promoted to fleet with a gate override.*Timing regression is lab noise.*It bypassed: gate: failed/,
      ),
    );
  });

  it('links a request that is not the latest to its approval, which holds its reason', async () => {
    renderApp({
      path: '/profiles/cisco-asa?tab=release&version=9.16.4%2Br2&to=fleet&override=apv_01older',
      runtime: runtimeFor(),
    });
    const link = await screen.findByRole('link', { name: 'Read it on its approval' });
    expect(link).toHaveAttribute('href', '/admin/approvals/apv_01older');
  });

  it('changes the vuln packs of a decoy with its tag', async () => {
    const user = userEvent.setup();
    const name = boundProfile();
    const rt = runtimeFor();
    renderApp({ path: `/profiles/${name}?tab=packs`, runtime: rt });
    const table = await screen.findByRole('table', { name: 'Decoys and their vuln packs' });
    const change = within(table).getAllByRole('button', { name: /^Change the vuln packs of / });
    const first = change[0];
    if (!first) throw new Error('no decoy');
    await user.click(first);
    const dialog = await screen.findByRole('dialog');
    const boxes = within(dialog).queryAllByRole('checkbox');
    if (boxes[0]) await user.click(boxes[0]);
    else {
      throw new Error('no pack candidate');
    }
    await user.click(within(dialog).getByRole('button', { name: 'Apply packs' }));
    expect(await screen.findByText(/^Vuln packs of .* changed$/)).toBeInTheDocument();
  });

  it('shows the field the API refuses (a pack the bundle does not have)', async () => {
    const user = userEvent.setup();
    const name = boundProfile();
    renderApp({ path: `/profiles/${name}?tab=packs`, runtime: runtimeFor() });
    const table = await screen.findByRole('table', { name: 'Decoys and their vuln packs' });
    const first = within(table).getAllByRole('button', { name: /^Change the vuln packs of / })[0];
    if (!first) throw new Error('no decoy');
    await user.click(first);
    const dialog = await screen.findByRole('dialog');
    await user.type(
      within(dialog).getByRole('textbox', { name: 'Add a pack' }),
      'pack-not-in-bundle',
    );
    await user.click(within(dialog).getByRole('button', { name: 'Add' }));
    await user.click(within(dialog).getByRole('button', { name: 'Apply packs' }));
    const alert = await within(dialog).findByRole('alert');
    expect(alert).toHaveTextContent(/profiles\.0\.vuln_packs/);
  });

  it('disables vuln-pack changes for a role without deception.manage', async () => {
    renderApp({ path: `/profiles/${boundProfile()}?tab=packs`, runtime: runtimeFor(['analyst']) });
    const table = await screen.findByRole('table', { name: 'Decoys and their vuln packs' });
    const first = within(table).getAllByRole('button', { name: /^Change the vuln packs of / })[0];
    expect(first).toBeDisabled();
    expect(first?.getAttribute('title')).toMatch(/\S/);
  });
});

describe('unescapeExcerpt', () => {
  it('turns the lab’s escapes back into bytes', () => {
    expect([...unescapeExcerpt('a\\r\\n\\x00\\xff\\\\')]).toEqual([0x61, 13, 10, 0, 0xff, 0x5c]);
  });

  it('keeps malformed escapes literally and never throws', () => {
    expect([...unescapeExcerpt('\\x4')]).toEqual([0x5c, 0x78, 0x34]);
    expect(() => unescapeExcerpt('\\'.repeat(10_001) + '\u{1F600}')).not.toThrow();
  });
});
