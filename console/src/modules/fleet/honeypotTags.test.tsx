import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import type { Transport } from '@/api';
import { paths } from '@/app/paths';
import { renderApp, testRuntime, type TestRuntime } from '@/test/utils';
import { parseFindings, MAX_IMPORT } from './honeypotImport';

const list = async (runtime: TestRuntime) =>
  (await runtime.transport.call('listHoneypotTags', { query: {} })).body.items;
const decoys = async (runtime: TestRuntime) =>
  (await runtime.transport.call('listDecoys', { query: { limit: 500 } })).body.items;
const burnOf = async (runtime: TestRuntime, id: string) =>
  (await runtime.transport.call('getFleetHealth')).body.decoys.find((d) => d.id === id)!;

/** The bodies sent to `op`. */
function sent(runtime: TestRuntime, op: string) {
  const spy = vi.spyOn(runtime.transport, 'call');
  return () =>
    spy.mock.calls
      .filter((c) => c[0] === (op as never))
      .map((c) => (c[1] as { body: unknown }).body);
}

const open = async (runtime: TestRuntime) => {
  renderApp({ path: paths.honeypotTags(), runtime });
  return screen.findByRole('grid', { name: 'Honeypot tags' });
};

/** A decoy that no finding names, with at least one address. */
async function clean(runtime: TestRuntime) {
  const tagged = new Set((await list(runtime)).map((t) => t.decoy));
  return (await decoys(runtime)).find(
    (d) => !tagged.has(d.id) && d.spec.addresses.length > 0 && d.spec.lifecycle !== 'retired',
  )!;
}

describe('honeypot tags', () => {
  it('lists the findings with why they count, and never links a reference', async () => {
    const runtime = testRuntime({ roles: ['deception'] });
    const findings = await list(runtime);
    expect(findings.length).toBeGreaterThan(0);
    const grid = await open(runtime);
    await waitFor(() => expect(within(grid).getAllByText('Counts').length).toBeGreaterThan(0));
    const reference = within(grid).getAllByText('https://scan.example/host/illustrative')[0]!;
    expect(reference.closest('a')).toBeNull();
  });

  it('records a finding by hand, which burns the decoy and advises to rotate it', async () => {
    const runtime = testRuntime({ roles: ['deception'] });
    const user = userEvent.setup();
    const decoy = await clean(runtime);
    const before = await burnOf(runtime, decoy.id);
    expect(before.rotation).toBeUndefined();
    const bodies = sent(runtime, 'recordHoneypotTag');
    await open(runtime);
    await user.click(screen.getByRole('button', { name: 'Record finding' }));
    const dialog = await screen.findByRole('dialog', { name: 'Record finding' });
    const record = within(dialog).getByRole('button', { name: 'Record' });
    expect(record).toBeDisabled();
    await within(dialog).findByRole('option', { name: new RegExp(decoy.id) });
    await user.selectOptions(within(dialog).getByLabelText('Decoy'), decoy.id);
    await user.selectOptions(within(dialog).getByLabelText('Address'), decoy.spec.addresses[0]!);
    await user.type(within(dialog).getByLabelText('Source'), ' a report ');
    await user.type(within(dialog).getByLabelText('Tag'), 'honeypot');
    await user.click(record);
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(bodies()).toEqual([
      { decoy: decoy.id, source: 'a report', tag: 'honeypot', address: decoy.spec.addresses[0] },
    ]);
    const after = await burnOf(runtime, decoy.id);
    expect(after.burn).toBe('burned');
    expect(after.rotation?.because).toBe('honeypot_tag');
    expect(after.telemetry?.honeypot_tags?.join()).toContain('a report: honeypot');
    expect(await screen.findByText('a report', { exact: false })).toBeInTheDocument();
  });

  it('shows what the server says about a refused entry', async () => {
    const runtime = testRuntime({ roles: ['deception'] });
    const user = userEvent.setup();
    const decoy = await clean(runtime);
    await open(runtime);
    await user.click(screen.getByRole('button', { name: 'Record finding' }));
    const dialog = await screen.findByRole('dialog', { name: 'Record finding' });
    await within(dialog).findByRole('option', { name: new RegExp(decoy.id) });
    await user.selectOptions(within(dialog).getByLabelText('Decoy'), decoy.id);
    await user.type(within(dialog).getByLabelText('Source'), 'a report');
    await user.type(within(dialog).getByLabelText('Tag'), 'honeypot');
    // A time far ahead is the server's to refuse.
    await user.type(
      within(dialog).getByLabelText('Seen at (your local time; empty: now)'),
      '2099-01-01T00:00',
    );
    await user.click(within(dialog).getByRole('button', { name: 'Record' }));
    expect(await within(dialog).findByRole('alert', { name: 'Refused' })).toHaveTextContent(
      'observed_at',
    );
    expect((await list(runtime)).some((t) => t.decoy === decoy.id)).toBe(false);
  });

  it('imports by address, lists what no decoy has, and does not double what stands', async () => {
    const runtime = testRuntime({ roles: ['analyst'] });
    const user = userEvent.setup();
    const decoy = await clean(runtime);
    const items = [
      { address: decoy.spec.addresses[0]!, source: 'a scan', tag: 'honeypot' },
      { address: '198.51.100.254', source: 'a scan', tag: 'honeypot' },
    ];
    await open(runtime);
    await user.click(screen.getByRole('button', { name: 'Import findings' }));
    const dialog = await screen.findByRole('dialog', { name: 'Import findings' });
    await user.click(within(dialog).getByLabelText('Findings (JSON)'));
    await user.paste(JSON.stringify({ items }));
    await user.click(within(dialog).getByRole('button', { name: 'Import 2' }));
    // Something was left out: the result is an alert, so it is announced.
    expect(await screen.findByRole('alert', { name: 'Import result' })).toHaveTextContent(
      /1 recorded, 0 seen again. No decoy has 198\.51\.100\.254/,
    );
    const again = await runtime.transport.call('importHoneypotTags', { body: { items } });
    expect(again.body.recorded).toBe(0);
    expect(again.body.refreshed).toBe(1);
  });

  it('reads a chosen file and says what is wrong with it before anything is sent', async () => {
    const runtime = testRuntime({ roles: ['deception'] });
    const user = userEvent.setup();
    const bodies = sent(runtime, 'importHoneypotTags');
    await open(runtime);
    await user.click(screen.getByRole('button', { name: 'Import findings' }));
    const dialog = await screen.findByRole('dialog', { name: 'Import findings' });
    await user.upload(
      within(dialog).getByLabelText('JSON file (optional)'),
      new File(['[{"address": "192.0.2.1", "tag": "x"}]'], 'f.json', { type: 'application/json' }),
    );
    expect(await within(dialog).findByText('Finding 1 has no source.')).toBeInTheDocument();
    expect(within(dialog).getByRole('button', { name: 'Import' })).toBeDisabled();
    expect(bodies()).toEqual([]);
  });

  it('clears a finding after asking, with the reason if one is given', async () => {
    const runtime = testRuntime({ roles: ['deception'] });
    const user = userEvent.setup();
    const standing = (await list(runtime)).find((t) => t.standing)!;
    const bodies = sent(runtime, 'clearHoneypotTag');
    const grid = await open(runtime);
    const clears = await within(grid).findAllByRole('button', { name: /^Clear the finding/ });
    await user.click(clears[0]!);
    const dialog = await screen.findByRole('dialog', { name: 'Clear this finding?' });
    await user.type(within(dialog).getByLabelText('Why (optional)'), 'seen it was wrong');
    await user.click(within(dialog).getByRole('button', { name: 'Clear finding' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(bodies()).toEqual([{ note: 'seen it was wrong' }]);
    const after = await list(runtime);
    expect(after.filter((t) => t.cleared_at)).toHaveLength(1);
    expect(after.find((t) => t.cleared_at)!.standing).toBe(false);
    expect(standing.standing).toBe(true);
    expect(await within(grid).findByText('Cleared')).toBeInTheDocument();
  });

  it('gives a viewer the list and no way to change it', async () => {
    const runtime = testRuntime({ roles: ['viewer'] });
    const grid = await open(runtime);
    await waitFor(() => expect(within(grid).getAllByText('Counts').length).toBeGreaterThan(0));
    expect(screen.getByRole('button', { name: 'Record finding' })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Import findings' })).toBeDisabled();
    for (const clear of within(grid).getAllByRole('button', { name: /^Clear the finding/ }))
      expect(clear).toBeDisabled();
  });

  it('is filtered to one decoy from its page', async () => {
    const runtime = testRuntime({ roles: ['deception'] });
    const user = userEvent.setup();
    const tagged = (await list(runtime)).find((t) => t.standing)!;
    const transport: Transport = runtime.transport;
    const spy = vi.spyOn(transport, 'call');
    const { router } = renderApp({ path: paths.decoy(tagged.decoy), runtime });
    await user.click(await screen.findByRole('link', { name: 'All findings' }));
    expect(router.state.location.pathname).toBe('/fleet/honeypot-tags');
    await screen.findByRole('grid', { name: 'Honeypot tags' });
    await waitFor(() =>
      expect(
        spy.mock.calls.some(
          (c) =>
            c[0] === 'listHoneypotTags' &&
            (c[1] as { query: { q?: string } }).query.q?.startsWith(`decoy:`),
        ),
      ).toBe(true),
    );
  });
});

describe('parseFindings', () => {
  const ok = { address: '192.0.2.1', source: 's', tag: 't' };
  it.each([
    ['[', 'Not valid JSON.'],
    ['7', 'Expected a list of findings.'],
    ['{}', 'Expected a list of findings.'],
    ['[]', `Expected 1 to ${MAX_IMPORT} findings.`],
    ['[1]', 'Finding 1 is not an object.'],
    [
      JSON.stringify([{ ...ok, extra: 'x' }]),
      'Finding 1 has a member the API does not take: extra.',
    ],
    [JSON.stringify([{ ...ok, note: 3 }]), 'Finding 1: note is not text.'],
    [JSON.stringify([ok, { address: '192.0.2.2', source: 's' }]), 'Finding 2 has no tag.'],
    [
      JSON.stringify(Array.from({ length: MAX_IMPORT + 1 }, () => ok)),
      `Expected 1 to ${MAX_IMPORT} findings.`,
    ],
  ])('refuses %s', (text, problem) => {
    expect(parseFindings(text)).toEqual({ problem });
  });

  it('takes a list or {items}', () => {
    expect(parseFindings(JSON.stringify([ok]))).toEqual({ items: [ok] });
    expect(parseFindings(JSON.stringify({ items: [ok] }))).toEqual({ items: [ok] });
  });
});
