import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { paths } from '@/app/paths';
import { answerWith } from '@/test/answers';
import { renderApp, testRuntime } from '@/test/utils';
import { generationText } from './generation';

// Fields that a server may or may not send: shown when present, nothing put in their place when
// absent. `answerWith` checks every altered answer against the contract.

describe('how far a node is behind', () => {
  it('is said only when both generations are known', () => {
    expect(generationText(3, 5)).toBe('3 (2 behind 5)');
    expect(generationText(5, 5)).toBe('5');
    expect(generationText(6, 5)).toBe('6');
    expect(generationText(5, null)).toBe('5');
    expect(generationText(undefined, 5)).toBeNull();
    expect(generationText(null, 5)).toBeNull();
  });
});

describe('fields a server may send', () => {
  it('has its retention reasons shown in place of what the console infers', async () => {
    const runtime = testRuntime({ roles: ['admin'] });
    answerWith(runtime, 'getRetention', (v) => ({
      ...v,
      enforced: false,
      not_enforced: [
        { reason: 'pass_overdue' as const, detail: 'No expiry pass for <b>3</b> intervals' },
        { reason: 'store_rules' as const, detail: 'A table keeps events longer than 90 days' },
      ],
    }));
    renderApp({ path: paths.retention, runtime });
    const said = await screen.findByRole('list', { name: 'What the server says' });
    expect(
      within(said)
        .getAllByRole('listitem')
        .map((li) => li.textContent),
    ).toEqual([
      'No expiry pass for <b>3</b> intervals (pass_overdue)',
      'A table keeps events longer than 90 days (store_rules)',
    ]);
    // Text stays text, and the console's own guess is not put beside the server's word.
    expect(said.querySelector('b')).toBeNull();
    expect(screen.queryByRole('list', { name: 'What this answer shows' })).toBeNull();
    expect(screen.queryByText(/writes its reasons to its log/)).toBeNull();
  });

  it('has its rotation advice shown on the decoy and in the fleet health', async () => {
    const runtime = testRuntime({ roles: ['deception'] });
    const health = (await runtime.transport.call('getFleetHealth')).body;
    const decoy = health.decoys.find((d) => d.burn === 'ok') ?? health.decoys[0]!;
    answerWith(runtime, 'getFleetHealth', (h) => ({
      ...h,
      decoys: h.decoys.map((d) =>
        d.id === decoy.id
          ? {
              ...d,
              rotation: {
                because: 'honeypot_tag' as const,
                since: '2026-12-01T00:00:00Z',
                advice: 'Rotate the decoy to new addresses.',
              },
            }
          : { ...d, rotation: undefined },
      ),
    }));
    renderApp({ path: paths.decoy(decoy.id), runtime });
    expect(await screen.findByRole('alert', { name: 'Rotation advised' })).toHaveTextContent(
      'Rotate the decoy to new addresses. Why: a public honeypot tag. Since 2026-12-01 00:00:00Z.',
    );
    renderApp({ path: paths.fleetHealth, runtime });
    const badge = await screen.findByText('Rotate', { selector: 'span' });
    expect(badge).toHaveAttribute('title', 'Rotate the decoy to new addresses.');
  });

  it('shows no advice where the answer carries none', async () => {
    const runtime = testRuntime({ roles: ['deception'] });
    const health = (await runtime.transport.call('getFleetHealth')).body;
    answerWith(runtime, 'getFleetHealth', (h) => ({
      ...h,
      decoys: h.decoys.map((d) => ({ ...d, rotation: undefined })),
    }));
    renderApp({ path: paths.decoy(health.decoys[0]!.id), runtime });
    await screen.findByText('Burn status');
    expect(screen.queryByRole('alert', { name: 'Rotation advised' })).toBeNull();
  });

  it('has a node’s lag said, and no count of sessions the node did not give', async () => {
    const runtime = testRuntime({ roles: ['deception'] });
    answerWith(runtime, 'getFleetHealth', (h) => ({
      ...h,
      published_generation: 9,
      nodes: h.nodes.map((n) => ({
        ...n,
        telemetry: { ...n.telemetry!, applied_generation: 7, active_sessions: null },
      })),
    }));
    const farm = (await runtime.transport.call('listFarmNodes')).body.items[0]!;
    renderApp({ path: paths.farmNode(farm.id), runtime });
    const label = await screen.findByText('Applied generation', { selector: 'dt' });
    expect(label.nextElementSibling).toHaveTextContent('7 (2 behind 9)');
    expect(
      screen.getByText('Sessions in progress', { selector: 'dt' }).nextElementSibling,
    ).toHaveTextContent('—');
  });

  it('has an absorbed campaign lead to the one that took it in, on its page and in the list', async () => {
    const runtime = testRuntime({ roles: ['intel'] });
    const [gone, kept] = (await runtime.transport.call('listCampaigns', { query: {} })).body.items;
    const merged = { merged_into: kept!.id, ongoing: false };
    answerWith(runtime, 'getCampaign', (c) => (c.id === gone!.id ? { ...c, ...merged } : c));
    answerWith(runtime, 'listCampaigns', (page) => ({
      ...page,
      items: page.items.map((c) => (c.id === gone!.id ? { ...c, ...merged } : c)),
    }));
    const user = userEvent.setup();
    const { router } = renderApp({ path: paths.campaigns, runtime });
    const table = await screen.findByRole('grid', { name: 'Campaigns' });
    expect(await within(table).findAllByText('Merged')).toHaveLength(1);
    await router.navigate(paths.campaign(gone!.id));
    const note = await screen.findByRole('note', { name: 'Merged campaign' });
    expect(note).toHaveTextContent(`Merged into ${kept!.id}. Its activity continues there.`);
    await user.click(within(note).getByRole('link', { name: kept!.id }));
    expect(router.state.location.pathname).toBe(paths.campaign(kept!.id));
    // The one that took it in says nothing of the kind.
    await screen.findByRole('heading', { level: 1 });
    expect(screen.queryByRole('note', { name: 'Merged campaign' })).toBeNull();
  });
});

describe('fields the contract gained with the exposure, kill switch and miss views', () => {
  it('says why a version could not be compared', async () => {
    const runtime = testRuntime({ roles: ['intel'] });
    const exploits = (await runtime.transport.call('listExploits', { query: {} })).body.items;
    let vuln: string | undefined;
    for (const e of exploits) {
      const r = await runtime.transport.call('getExposure', { path: { vuln: e.vuln } });
      if (r.body.assets.length > 0) vuln = e.vuln;
    }
    expect(vuln).toBeDefined();
    answerWith(runtime, 'getExposure', (r) => ({
      ...r,
      assets: r.assets.map((a) => ({
        ...a,
        assessment: 'version_unknown' as const,
        version_unknown_reason: 'less_precise' as const,
      })),
    }));
    renderApp({ path: paths.exploit(vuln!, 'exposure'), runtime });
    expect(
      (await screen.findAllByText('Version less precise than the range')).length,
    ).toBeGreaterThan(0);
  });

  it.each([
    ['queued', 'Queued: nothing says it arrived yet'],
    ['delivered', 'Delivered'],
    ['given_up', 'Given up: the receiver never accepted it'],
    ['not_queued', 'Not queued: nobody was told'],
  ] as const)('says that a kill switch notification is %s', async (state, label) => {
    const runtime = testRuntime({ roles: ['admin'] });
    const first = (await runtime.transport.call('listKillSwitches', { query: {} })).body.items[0]!;
    answerWith(runtime, 'getKillSwitch', (s) => ({
      ...s,
      notification: { of: 'engaged' as const, state, at: s.engaged_at, attempts: 2 },
    }));
    renderApp({ path: paths.killSwitch(first.id), runtime });
    const term = await screen.findByText('Notification', { selector: 'dt' });
    expect(term.nextElementSibling).toHaveTextContent(`${label} of the engagement, since`);
    expect(term.nextElementSibling).toHaveTextContent('2 attempts');
  });

  it.each([
    ['rebuilt', /rebuilt \(HTTP\/2\), not the client’s bytes/],
    ['cut', /was cut: it cannot be replayed/],
    ['not_kept', /No complete request was kept/],
  ] as const)('offers no replay of a miss that is %s', async (why, said) => {
    const runtime = testRuntime({ roles: ['deception'] });
    const first = (await runtime.transport.call('listMisses', { query: {} })).body.items[0]!;
    answerWith(runtime, 'listMisses', (page) => ({
      ...page,
      items: page.items.map((m) => ({
        ...m,
        status: 'open' as const,
        replays: [],
        not_replayable: why,
        request: { ...m.request, form: 'rebuilt' as const, truncated: why === 'cut' },
      })),
    }));
    renderApp({ path: paths.profileMisses(undefined, first.id), runtime });
    expect(await screen.findByText(said)).toBeVisible();
    expect(screen.getByRole('button', { name: 'Replay in lab' })).toBeDisabled();
    expect(screen.getByText(/these are not the client’s bytes/)).toBeInTheDocument();
  });
});
