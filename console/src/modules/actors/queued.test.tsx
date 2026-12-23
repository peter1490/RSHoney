import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { renderApp, testRuntime, testWorld, type TestRuntime } from '@/test/utils';

// Merge, split and pins of a server whose clustering engine runs in the workers: the API queues
// them (202) and the page follows the request until the engine answers.

const world = testWorld();
const [first, second, third] = world.actors;
if (!first || !second || !third) throw new Error('the test world has too few actors');

const queueing = () => testRuntime({ roles: ['intel'], faults: ['cluster_queue'] });
const requestsOf = (search: string) =>
  (new URLSearchParams(search).get('requests') ?? '').split(',').filter(Boolean);

async function merge(user: ReturnType<typeof userEvent.setup>, absorbed: string) {
  await user.click(await screen.findByRole('button', { name: 'Merge actors' }));
  const dialog = await screen.findByRole('dialog', { name: 'Merge actors into this one?' });
  await user.type(within(dialog).getByRole('textbox', { name: /Actors to absorb/ }), absorbed);
  await user.type(within(dialog).getByRole('textbox', { name: /Reason/ }), 'Shared TLS client');
  await user.click(within(dialog).getByRole('button', { name: 'Merge actor' }));
  await waitFor(() => expect(dialog).not.toBeInTheDocument());
}

/** The card of the request followed first. */
const card = (title: RegExp) => screen.findByRole('region', { name: title });

/** Queues a request through the API, as another tab of the same analyst would. */
async function queuedMerge(runtime: TestRuntime, into: string, absorbed: string) {
  const actor = await runtime.transport.call('getActor', { path: { id: into } });
  const res = await runtime.transport.call('mergeActors', {
    path: { id: into },
    body: { actors: [absorbed], reason: 'Same operator' },
    ifMatch: actor.body.etag,
  });
  if (res.status !== 202) throw new Error(`expected a queued request, got ${res.status}`);
  return res.body.id;
}

describe('Requests queued for the clustering engine', () => {
  it('says a merge is queued, not done, and follows it until the engine applies it', async () => {
    const user = userEvent.setup();
    const runtime = queueing();
    const { router } = renderApp({ path: `/actors/${first.id}`, runtime });
    await merge(user, second.id);

    const notifications = screen.getByRole('region', { name: 'Notifications' });
    expect(
      await within(notifications).findByText('Queued for the clustering engine'),
    ).toBeInTheDocument();
    expect(within(notifications).queryByText('Actors merged')).toBeNull();
    const [id] = requestsOf(router.state.location.search);
    expect(id).toMatch(/^aop_/);
    expect(new URLSearchParams(router.state.location.search).get('tab')).toBe('operations');

    const request = await card(/^Merge queued for the clustering engine/);
    expect(within(request).getByText('Waiting for the clustering engine')).toBeInTheDocument();
    expect(
      within(request).getByRole('status', { name: 'Waiting for the clustering engine' }),
    ).toBeInTheDocument();
    expect(within(request).getByText(id!)).toBeInTheDocument();
    expect(within(request).getByText('Not applied yet')).toBeInTheDocument();
    expect(within(request).queryByRole('button', { name: 'Undo' })).toBeNull();
    // Nothing is merged while the engine has not taken it.
    const before = await runtime.transport.call('getActor', { path: { id: second.id } });
    expect(before.body.status).toBe('live');

    await user.click(within(request).getByRole('button', { name: 'Check again' }));
    expect(await within(request).findByText('Applied')).toBeInTheDocument();
    expect(within(request).getByText(/^Applied: the actor changed\./)).toBeInTheDocument();
    expect(
      within(request).getByRole('button', { name: "Copy the engine's operation identifier" }),
    ).toBeInTheDocument();
    const after = await runtime.transport.call('getActor', { path: { id: second.id } });
    expect(after.body.status).toBe('merged');
    expect(within(request).getByRole('button', { name: 'Reload the actor' })).toBeInTheDocument();
  });

  it('says why the engine refused a request, with the current revision when it was stale', async () => {
    const user = userEvent.setup();
    const runtime = queueing();
    const id = await queuedMerge(runtime, first.id, second.id);
    // Someone else changes the actor before the engine takes the request.
    const fresh = await runtime.transport.call('getActor', { path: { id: first.id } });
    await runtime.transport.call('updateActor', {
      path: { id: first.id },
      body: { note: 'parallel edit', reason: 'context' },
      ifMatch: fresh.body.etag,
    });
    renderApp({ path: `/actors/${first.id}?tab=operations&requests=${id}`, runtime });
    const request = await card(/^Merge queued for the clustering engine/);
    await user.click(await within(request).findByRole('button', { name: 'Check again' }));
    const refusal = await within(request).findByRole('alert', {
      name: 'Refused by the clustering engine',
    });
    expect(refusal).toHaveTextContent(/revision \d+: reload it and ask again/);
    expect(within(request).getByRole('button', { name: 'Undo' })).toBeDisabled();
    expect(within(request).getByRole('button', { name: 'Undo' }).getAttribute('title')).toBe(
      'The engine refused it: nothing to undo',
    );
  });

  it('queues the undo of an applied request, and follows it too', async () => {
    const user = userEvent.setup();
    const runtime = queueing();
    const id = await queuedMerge(runtime, first.id, second.id);
    await runtime.transport.call('getClusterOperation', { path: { id } });
    await runtime.transport.call('getClusterOperation', { path: { id } });
    const { router } = renderApp({
      path: `/actors/${first.id}?tab=operations&requests=${id}`,
      runtime,
    });
    const request = await card(/^Merge queued for the clustering engine/);
    await user.click(await within(request).findByRole('button', { name: 'Undo' }));
    const confirm = screen.getByRole('dialog', { name: 'Undo this request?' });
    await user.type(within(confirm).getByRole('textbox', { name: /Reason/ }), 'Wrong cluster');
    await user.click(within(confirm).getByRole('button', { name: 'Undo operation' }));
    await waitFor(() => expect(confirm).not.toBeInTheDocument());
    expect(await screen.findByText('Undo queued for the clustering engine')).toBeInTheDocument();

    const ids = requestsOf(router.state.location.search);
    expect(ids).toHaveLength(2);
    expect(ids[1]).toBe(id);
    const undo = await card(/^Undo queued for the clustering engine/);
    expect(within(undo).getByText('Waiting for the clustering engine')).toBeInTheDocument();
    // The earlier request stays listed, and can be shown again.
    const earlier = screen.getByRole('list', { name: 'Earlier requests to the clustering engine' });
    expect(within(earlier).getByText('Merge')).toBeInTheDocument();
    expect(within(earlier).getByText('Applied')).toBeInTheDocument();
    await user.click(within(earlier).getByRole('button', { name: 'Show' }));
    expect(requestsOf(router.state.location.search)[0]).toBe(id);
    await card(/^Merge queued for the clustering engine/);
  });

  it('forgets a request the analyst stops following, and admits an unknown identifier', async () => {
    const user = userEvent.setup();
    const unknown = 'aop_01900000000000000000000000';
    const { router } = renderApp({
      path: `/actors/${first.id}?tab=operations&requests=${unknown},not-an-id`,
      runtime: queueing(),
    });
    const request = await card(/^Request to the clustering engine/);
    expect(await within(request).findByRole('note')).toHaveTextContent(
      `No request ${unknown} is known to the API.`,
    );
    // What is not an identifier is not asked about.
    expect(screen.queryByText(/not-an-id/)).toBeNull();
    await user.click(within(request).getByRole('button', { name: 'Stop following this request' }));
    expect(requestsOf(router.state.location.search)).toEqual([]);
    expect(screen.queryByRole('region', { name: /^Request to the clustering engine/ })).toBeNull();
  });

  it('follows a queued split and a queued pin the same way', async () => {
    const user = userEvent.setup();
    const many = world.actors.find((a) => a.ips.length >= 3) ?? third;
    const { router } = renderApp({ path: `/actors/${many.id}?tab=sources`, runtime: queueing() });
    const grid = await screen.findByRole('grid', { name: 'Sources' });
    const [box] = await within(grid).findAllByRole('checkbox', { name: /Select row/i });
    await user.click(box!);
    await user.click(screen.getByRole('button', { name: 'Split these sources…' }));
    const split = screen.getByRole('dialog', { name: 'Split sources out of this actor?' });
    await user.type(within(split).getByRole('textbox', { name: /Reason/ }), 'Another operator');
    await user.click(within(split).getByRole('button', { name: 'Split 1 source' }));
    await waitFor(() => expect(split).not.toBeInTheDocument());
    await card(/^Split queued for the clustering engine/);
    expect(requestsOf(router.state.location.search)).toHaveLength(1);
    expect(screen.queryByText('Sources split')).toBeNull();

    await user.click(screen.getByRole('button', { name: 'Pin sources' }));
    const pin = await screen.findByRole('dialog', { name: 'Pin two sources' });
    const other = world.actors.find((a) => a.id !== many.id && a.ips.length > 0)!;
    await user.type(within(pin).getByRole('textbox', { name: /Other source/ }), other.ips[0]!);
    await user.type(within(pin).getByRole('textbox', { name: /Reason/ }), 'Same operator');
    await user.click(within(pin).getByRole('button', { name: 'Pin together' }));
    await waitFor(() => expect(pin).not.toBeInTheDocument());
    await card(/^Pin together queued for the clustering engine/);
    expect(requestsOf(router.state.location.search)).toHaveLength(2);
    expect(screen.queryByText('Sources pinned together')).toBeNull();
  });
});

describe('Requests made elsewhere', () => {
  it('are said to be unlisted, with the audit records of the actor for those who read them', async () => {
    const actor = testWorld().actors[1]!;
    renderApp({ path: `/actors/${actor.id}?tab=operations`, roles: ['admin'] });
    expect(
      await screen.findByText(/still wait for the clustering engine are not listed/),
    ).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'What was asked, in the audit log' })).toHaveAttribute(
      'href',
      expect.stringContaining(encodeURIComponent(`object_id:"${actor.id}"`)),
    );
  });

  it('name the audit log without a link for a role that does not read it', async () => {
    const actor = testWorld().actors[1]!;
    renderApp({ path: `/actors/${actor.id}?tab=operations`, roles: ['intel'] });
    expect(
      await screen.findByText(/The audit log, which your role does not read/),
    ).toBeInTheDocument();
    expect(screen.queryByRole('link', { name: /audit log/ })).toBeNull();
  });
});
