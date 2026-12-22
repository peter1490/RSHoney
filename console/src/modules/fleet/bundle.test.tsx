/**
 * The release of a version: uploading its bundle, the server's refusals, and what farm nodes say
 * they run.
 */

import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type * as S from '@/api/schemas';
import { paths } from '@/app/paths';
import { renderApp, testRuntime, type TestRuntime } from '@/test/utils';
import { bundlePath, overLimit, sha256Hex } from './bundleFiles';

const MANIFEST = 'name: illustrative\n';

async function register(runtime: TestRuntime, manifest = MANIFEST) {
  const sha = await sha256Hex(new Blob([manifest]));
  const res = await runtime.transport.call('registerProfileVersion', {
    body: {
      profile: 'illustrative-svc@1.0',
      bundle_sha256: sha,
      channel: 'development',
      signed_by: null,
    },
  });
  return res.body;
}

const file = (name: string, content: string) => new File([content], name);

async function openVersion(runtime: TestRuntime) {
  const user = userEvent.setup();
  renderApp({ path: paths.profileVersion('illustrative-svc@1.0'), runtime });
  const card = await screen.findByRole('region', { name: 'Release bundle' });
  const input = within(card).getByLabelText('Bundle folder');
  return { user, card, input };
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe('Bundle paths and limits', () => {
  it('drops the folder a directory upload names first', () => {
    expect(bundlePath({ name: 'a', webkitRelativePath: 'svc/blobs/a' })).toBe('blobs/a');
    expect(bundlePath({ name: 'manifest.yaml', webkitRelativePath: '' })).toBe('manifest.yaml');
  });

  it('says why the server would refuse a large bundle', () => {
    const big = { path: 'blobs/x', file: { size: 17 * 1024 * 1024 } as File };
    expect(overLimit([big])).toBe('blobs/x is over 16 MiB');
    expect(overLimit([])).toBeNull();
  });
});

describe('Uploading a release bundle', () => {
  it('stores the registered manifest and says nothing was published', async () => {
    const runtime = testRuntime({ roles: ['deception'] });
    await register(runtime);
    const { user, card, input } = await openVersion(runtime);
    await user.upload(input, [file('manifest.yaml', MANIFEST), file('profile.yaml', 'x')]);
    const chosen = await within(card).findByText(/^[0-9a-f]{64}$/, { selector: 'span.mono' });
    expect(chosen).toBeInTheDocument();
    expect(within(card).queryByRole('alert')).toBeNull();
    await user.click(within(card).getByRole('button', { name: 'Upload bundle' }));
    const result = await within(card).findByRole('status', { name: 'Upload result' });
    expect(result).toHaveTextContent(
      'No signature.yaml in the upload: farm nodes refuse an unsigned release unless they are configured otherwise',
    );
    expect(result).toHaveTextContent('nothing was published');
  });

  it('says beforehand that an upload nothing uses is only stored', async () => {
    const runtime = testRuntime({ roles: ['deception'] });
    await register(runtime);
    const { card } = await openVersion(runtime);
    await waitFor(() =>
      expect(within(card).getByRole('note', { name: 'What an upload does' })).toHaveTextContent(
        'No deployed decoy uses this version: this upload is stored and nothing is published.',
      ),
    );
  });

  it('says beforehand that a fleet version in use is published at once', async () => {
    const runtime = testRuntime({ roles: ['deception'] });
    const decoys = (await runtime.transport.call('listDecoys', { query: { limit: 200 } })).body
      .items;
    const versions = (
      await runtime.transport.call('listProfileVersions', { query: { limit: 200 } })
    ).body.items;
    const used = versions.find(
      (v) =>
        v.spec.channel === 'fleet' &&
        decoys.some(
          (d) =>
            d.spec.lifecycle === 'active' &&
            d.spec.profiles.some((b) => b.profile === v.spec.profile),
        ),
    );
    if (!used) throw new Error('no fleet version in use');
    renderApp({ path: paths.profileVersion(used.spec.profile), runtime });
    const card = await screen.findByRole('region', { name: 'Release bundle' });
    await waitFor(() =>
      expect(within(card).getByRole('alert', { name: 'What an upload does' })).toHaveTextContent(
        /this upload is published at once and reaches its farm nodes without a promotion/,
      ),
    );
    expect(card).not.toHaveTextContent('reaches no node');
  });

  it('says beforehand which nodes a development version in use goes to, and it is so', async () => {
    const runtime = testRuntime({ roles: ['deception'] });
    const v = await register(runtime);
    const decoys = (await runtime.transport.call('listDecoys', { query: { limit: 200 } })).body
      .items;
    const live = decoys.find((d) => d.spec.lifecycle === 'active' && d.spec.profiles.length === 1);
    const binding = live?.spec.profiles[0];
    if (!live || !binding) throw new Error('no live decoy');
    await runtime.transport.call('replaceDecoy', {
      path: { id: live.id },
      body: { ...live.spec, profiles: [{ ...binding, profile: v.spec.profile }] },
      ifMatch: live.meta.etag,
    });
    const { user, card, input } = await openVersion(runtime);
    await waitFor(() =>
      expect(within(card).getByRole('alert', { name: 'What an upload does' })).toHaveTextContent(
        'A deployed decoy uses this version: this upload is published at once. Of the farm nodes, only those labelled rsh.development-releases get it.',
      ),
    );
    await user.upload(input, file('manifest.yaml', MANIFEST));
    await user.click(within(card).getByRole('button', { name: 'Upload bundle' }));
    const result = await within(card).findByRole('status', { name: 'Upload result' });
    expect(result).toHaveTextContent('no farm node gets it until it is promoted');
  });

  it('shows the server refusal of another manifest, after warning', async () => {
    const runtime = testRuntime({ roles: ['deception'] });
    await register(runtime);
    const { user, card, input } = await openVersion(runtime);
    await user.upload(input, file('manifest.yaml', 'name: another\n'));
    expect(
      await within(card).findByRole('alert', { name: 'Not the registered manifest' }),
    ).toBeInTheDocument();
    await user.click(within(card).getByRole('button', { name: 'Upload bundle' }));
    expect(await within(card).findByRole('alert', { name: 'Upload refused' })).toHaveTextContent(
      'the SHA-256 of manifest.yaml is not the registered bundle_sha256',
    );
  });

  it('cannot upload to a withdrawn version', async () => {
    const runtime = testRuntime({ roles: ['deception'] });
    const v = await register(runtime);
    await runtime.transport.call('replaceProfileVersion', {
      path: { id: v.id },
      body: { ...v.spec, channel: 'withdrawn' },
      ifMatch: v.meta.etag,
    });
    const { card } = await openVersion(runtime);
    await waitFor(() =>
      expect(within(card).getByRole('button', { name: 'Upload bundle' })).toHaveAttribute(
        'title',
        'This version is withdrawn',
      ),
    );
  });
});

describe('Farm nodes running a version', () => {
  it('lists the nodes that report it, with whether the bundle is the registered one', async () => {
    const runtime = testRuntime({ roles: ['deception'] });
    const health = await runtime.transport.call('getFleetHealth');
    const node = health.body.nodes.find((n) => (n.content?.report.releases ?? []).length > 0);
    const release = node?.content?.report.releases?.[0];
    if (!node || !release) throw new Error('no node runs a release');
    renderApp({ path: paths.profileVersion(release.profile), runtime });
    const table = await screen.findByRole('table', { name: 'Farm nodes running the version' });
    expect(table).toHaveTextContent(node.name);
    expect(table).toHaveTextContent('The registered one');
    expect(table).toHaveTextContent('From the control plane');
    expect(table).not.toHaveTextContent('Another bundle than the registered one');
  });

  it('never calls another bundle the registered one', async () => {
    const runtime = testRuntime({ roles: ['deception'] });
    const health = await runtime.transport.call('getFleetHealth');
    const release = health.body.nodes.flatMap((n) => n.content?.report.releases ?? [])[0];
    if (!release) throw new Error('no node runs a release');
    const real = runtime.transport.call.bind(runtime.transport) as unknown as (
      ...args: unknown[]
    ) => Promise<{ body: unknown }>;
    vi.spyOn(runtime.transport, 'call').mockImplementation((async (...args: unknown[]) => {
      const res = await real(...args);
      if (args[0] !== 'getFleetHealth') return res;
      const body = res.body as S.FleetHealth;
      const nodes = body.nodes.map((n) =>
        n.content
          ? {
              ...n,
              content: {
                ...n.content,
                report: {
                  ...n.content.report,
                  releases: (n.content.report.releases ?? []).map((r) => ({
                    ...r,
                    bundle_sha256: '0'.repeat(64),
                  })),
                },
              },
            }
          : n,
      );
      return { ...res, body: { ...body, nodes } };
    }) as unknown as typeof runtime.transport.call);
    renderApp({ path: paths.profileVersion(release.profile), runtime });
    const table = await screen.findByRole('table', { name: 'Farm nodes running the version' });
    expect(table).toHaveTextContent('Another bundle than the registered one');
    expect(table).not.toHaveTextContent('The registered one');
  });
});
