/**
 * The fleet as the grown contract states it: exposure follows the address, the organisation's
 * internal ranges, what a publication left out or did not carry, and campaign templates.
 */

import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { Decoy, DecoyView } from '@/api/schemas';
import { paths } from '@/app/paths';
import { renderApp, testRuntime, type TestRuntime } from '@/test/utils';
import { isInternalAddress, needsExposureApproval, parseNet } from './addresses';
import { approvalsNeeded } from './DecoyEditDialog';

afterEach(() => {
  vi.restoreAllMocks();
});

const deception = () => testRuntime({ roles: ['deception'] });

/** An address outside every special range. It is never contacted: the server is a mock. */
const PUBLIC = '203.0.114.7';

async function internalDecoy(runtime: TestRuntime): Promise<DecoyView> {
  const res = await runtime.transport.call('listDecoys', {
    query: { q: 'lifecycle:draft', limit: 500 },
  });
  const d = res.body.items[0];
  if (!d) throw new Error('no draft decoy');
  // The same draft as an internal one: the class under test.
  return { ...d, spec: { ...d.spec, exposure: 'internal' } };
}

/** A draft decoy on a public address whose class still says internal. */
async function publicDraft(runtime: TestRuntime): Promise<Decoy> {
  const base = await internalDecoy(runtime);
  const body: Decoy = {
    ...base.spec,
    id: 'dcy_0000000000000000000000000a',
    name: 'On a public address',
    addresses: [PUBLIC],
  };
  await runtime.transport.call('createDecoy', { body });
  return body;
}

/** Serves `op` with `over` merged into the answer, as a server could give it. */
function answering(runtime: TestRuntime, op: string, over: object) {
  type Untyped = (...args: unknown[]) => Promise<{ body: object }>;
  const call = runtime.transport.call.bind(runtime.transport) as unknown as Untyped;
  const altered: Untyped = async (...args) => {
    const result = await call(...args);
    return args[0] === op ? { ...result, body: { ...result.body, ...over } } : result;
  };
  vi.spyOn(runtime.transport, 'call').mockImplementation(
    altered as unknown as typeof runtime.transport.call,
  );
}

describe('exposure by address', () => {
  it('counts only the special ranges and the listed ones as internal', () => {
    for (const a of ['10.1.2.3', '203.0.113.5', '::ffff:10.0.0.1', 'fd00::1', '2001:db8::1'])
      expect(isInternalAddress(a, []), a).toBe(true);
    for (const a of [PUBLIC, '::ffff:8.8.8.8', '2001:4860::1', 'not an address', ''])
      expect(isInternalAddress(a, []), a).toBe(false);
    expect(isInternalAddress(PUBLIC, ['203.0.114.0/24'])).toBe(true);
    expect(parseNet('10.0.0.0/33')).toBeNull();
    expect(parseNet('10.0.0.0')).toBeNull();
    expect(parseNet('1::2::3/64')).toBeNull();
  });

  it('asks the two-person approval when a change makes or widens exposure', async () => {
    const spec = (await internalDecoy(deception())).spec;
    const facing: Decoy = { ...spec, addresses: [PUBLIC] };
    expect(needsExposureApproval(spec, facing, [])).toBe(true);
    expect(needsExposureApproval(facing, facing, [])).toBe(false);
    expect(needsExposureApproval(facing, { ...facing, sensor_group: 'elsewhere' }, [])).toBe(true);
    // A listed range is not the Internet.
    expect(needsExposureApproval(spec, facing, ['203.0.114.0/24'])).toBe(false);
    expect(approvalsNeeded(spec, facing)).toContainEqual(
      expect.objectContaining({
        kind: 'decoy.exposure',
        change: expect.objectContaining({ addresses: [PUBLIC] }) as unknown,
      }),
    );
  });

  it('says on the decoy that a public address faces the Internet, whatever the class', async () => {
    const runtime = deception();
    const d = await publicDraft(runtime);
    renderApp({ path: paths.decoy(d.id), runtime });
    await screen.findByRole('heading', { level: 1, name: 'On a public address' });
    await waitFor(() => expect(screen.getByText(/is not an internal address/)).toBeInTheDocument());
    expect(screen.getByRole('link', { name: 'internal ranges' })).toBeInTheDocument();
  });
});

describe('internal ranges', () => {
  it('lists what is internal, who faces the Internet by address, and files a change', async () => {
    const user = userEvent.setup();
    const runtime = deception();
    await publicDraft(runtime);
    const call = vi.spyOn(runtime.transport, 'call');
    renderApp({ path: paths.internalRanges, runtime });
    expect(await screen.findByText(/No range is listed/)).toBeInTheDocument();
    const facing = await screen.findByRole('list', { name: 'Internet-facing by address' });
    expect(facing).toHaveTextContent(`On a public address on ${PUBLIC}`);

    const box = screen.getByRole('textbox', { name: 'Ranges' });
    await user.type(box, '203.0.0.0/7');
    expect(screen.getByText(/203\.0\.0\.0\/7 is wider than \/8/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Request approval' })).toBeNull();

    await user.clear(box);
    await user.type(box, '203.0.114.0/24');
    await user.type(
      screen.getByRole('textbox', { name: /Reason for the request/ }),
      'Our own public range',
    );
    await user.click(screen.getByRole('button', { name: 'Request approval' }));
    await waitFor(() =>
      expect(call).toHaveBeenCalledWith('createApproval', {
        body: {
          kind: 'decoy.exposure',
          object_id: 'internal_ranges',
          reason: 'Our own public range',
          change: { ranges: ['203.0.114.0/24'] },
        },
      }),
    );
    // Filed, not in force: the list is unchanged.
    expect(screen.getByText(/No range is listed/)).toBeInTheDocument();
  });
});

describe('what a publication does not carry', () => {
  it('names the objects left out of the published state', async () => {
    const runtime = deception();
    answering(runtime, 'getPublishedDesiredState', {
      left_out: [{ object: 'decoy:dcy_x', code: 'no_sensor', message: 'no sensor in its group' }],
    });
    renderApp({ path: paths.desiredState, runtime });
    const list = await screen.findByRole('list', { name: 'Left out objects' });
    expect(list).toHaveTextContent('Decoy dcy_x: no_sensor, no sensor in its group');
  });

  it('keeps a sensor save on screen when the nodes do not have it', async () => {
    const user = userEvent.setup();
    const runtime = deception();
    const sensors = await runtime.transport.call('listSensors', { query: { limit: 1 } });
    const s = sensors.body.items[0];
    if (!s) throw new Error('no sensor');
    answering(runtime, 'replaceSensor', {
      publication: null,
      publication_error: 'signing key unavailable',
    });
    renderApp({ path: paths.sensor(s.id), runtime });
    await user.click(await screen.findByRole('button', { name: 'Edit' }));
    const form = await screen.findByRole('dialog', { name: /^Edit / });
    await user.click(within(form).getByRole('button', { name: 'Save' }));
    const result = await screen.findByRole('dialog', { name: `${s.spec.name} saved` });
    expect(result).toHaveTextContent('Sensor saved, but not published.');
    expect(result).toHaveTextContent('signing key unavailable');
  });
});

describe('campaign templates', () => {
  it('creates, edits and deletes a template', async () => {
    const user = userEvent.setup();
    const runtime = deception();
    const versions = await runtime.transport.call('listProfileVersions', { query: { limit: 1 } });
    const version = versions.body.items[0]?.id;
    if (!version) throw new Error('no profile version');
    const { router } = renderApp({ path: paths.campaignTemplates, runtime });

    await user.click(await screen.findByRole('button', { name: 'New template' }));
    let dialog = await screen.findByRole('dialog', { name: 'New campaign template' });
    const save = within(dialog).getByRole('button', { name: 'Save' });
    expect(save).toBeDisabled();
    await user.type(within(dialog).getByRole('textbox', { name: /^Name/ }), 'night-watch');
    await within(dialog).findByRole('option', { name: version });
    await user.selectOptions(
      within(dialog).getByRole('combobox', { name: 'Profile version' }),
      version,
    );
    await user.type(within(dialog).getByRole('textbox', { name: /Surfaces/ }), 'tcp/22 ssh');
    await user.type(within(dialog).getByRole('textbox', { name: /Placements/ }), 'eu-west: 2');
    await user.click(save);

    expect(
      await screen.findByRole('heading', { level: 1, name: 'night-watch' }),
    ).toBeInTheDocument();
    const stored = await runtime.transport.call('getCampaignTemplate', {
      path: { id: 'night-watch' },
    });
    expect(stored.body.placements).toEqual([{ sensor_group: 'eu-west', count: 2 }]);
    expect(stored.body.surfaces).toEqual([
      expect.objectContaining({ port: 22, protocol: 'ssh', transport: 'tcp' }),
    ]);

    await user.click(screen.getByRole('button', { name: 'Edit' }));
    dialog = await screen.findByRole('dialog', { name: 'Edit night-watch' });
    expect(within(dialog).getByRole('textbox', { name: /^Name/ })).toBeDisabled();
    await user.type(within(dialog).getByRole('textbox', { name: 'Description' }), 'Nights only');
    await user.click(within(dialog).getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(await screen.findByText('Nights only')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Delete' }));
    dialog = await screen.findByRole('dialog', { name: 'Delete night-watch' });
    expect(dialog).toHaveTextContent('Decoys already created from it do not change');
    await user.click(within(dialog).getByRole('button', { name: 'Delete' }));
    await waitFor(() => expect(router.state.location.pathname).toBe(paths.campaignTemplates));
    await expect(
      runtime.transport.call('getCampaignTemplate', { path: { id: 'night-watch' } }),
    ).rejects.toMatchObject({ code: 'not_found' });
  });

  it('offers no change to a role that only reads', async () => {
    renderApp({ path: paths.campaignTemplates, roles: ['analyst'] });
    expect(await screen.findByRole('button', { name: 'New template' })).toBeDisabled();
  });
});
