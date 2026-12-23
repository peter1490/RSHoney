import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from '@/api';
import { discoverModuleMocks, HOSTILE } from '@/api/mock';
import type { DisclosureView, FeedView } from '@/api/schemas';
import { renderApp, testRuntime, testWorld, type TestRuntime } from '@/test/utils';
import { evidenceOf, parseLines, parseSessionList } from './AddEntriesDialog';
import { canonical } from './guard';
import { paths, parsePushed, parseSessions } from '@/app/paths';

/** Nothing attacker-controlled became markup, a script, a link target or a download. */
function expectInert() {
  expect(document.querySelector('img')).toBeNull();
  expect(document.querySelector('script')).toBeNull();
  expect(document.querySelector('iframe, object, embed')).toBeNull();
  expect(document.querySelector('[onerror], [onload], [onclick], [onfocus]')).toBeNull();
  for (const a of document.querySelectorAll('a')) {
    const href = a.getAttribute('href') ?? '';
    expect(href).not.toMatch(/^\s*(javascript|data|vbscript):/i);
    expect(href.startsWith('/') || href.startsWith('#'), href).toBe(true);
  }
}

async function feedNamed(runtime: TestRuntime, name: string): Promise<FeedView> {
  const r = await runtime.transport.call('listFeeds', { query: { limit: 200 } });
  const f = r.body.items.find((x) => x.name === name);
  if (!f) throw new Error(`no mock feed ${name}`);
  return f;
}

async function disclosure(
  runtime: TestRuntime,
  test: (d: DisclosureView) => boolean,
): Promise<DisclosureView> {
  const r = await runtime.transport.call('listDisclosures', { query: { limit: 200 } });
  const d = r.body.items.find(test);
  if (!d) throw new Error('no such mock disclosure');
  return d;
}

/** A session that reached an exploit stage from a public source a blocking feed accepts. */
function attackerSession() {
  const ok = ['exploit_sprayer', 'hands_on_operator', 'commodity_bot', 'targeted'];
  const s = testWorld().sessions.find((x) => {
    const m = x.summary;
    const ip = m.source_ip ?? '';
    return (
      !x.hostile &&
      ok.includes(m.source_class ?? '') &&
      ['trigger', 'payload_delivery', 'execution', 'interactive'].includes(m.max_stage ?? '') &&
      /^(192\.0\.2|203\.0\.113)\.\d+$/.test(ip)
    );
  });
  if (!s?.summary.source_ip) throw new Error('no attacker session');
  return { id: s.summary.id, ip: s.summary.source_ip };
}

/** An address inside the allow-listed shared-egress range of the mock (198.51.100.240/28). */
const ALLOW_LISTED = '198.51.100.241';

/** A public documentation address that is no decoy of the world. */
function freeIp(): string {
  const decoys = new Set(testWorld().decoys.map((d) => d.ip));
  for (let n = 10; n < 250; n++) if (!decoys.has(`192.0.2.${n}`)) return `192.0.2.${n}`;
  throw new Error('no free address');
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe('Sharing paths and parsing', () => {
  it('builds and reads push links, keeping only well-formed values', () => {
    const sid = attackerSession().id;
    const link = paths.publishIndicators(
      [{ kind: 'url', value: 'http://203.0.113.9/a?b=c&d' }],
      [sid],
    );
    expect(link).toBe(`/sharing?ioc=url%3Ahttp%3A%2F%2F203.0.113.9%2Fa%3Fb%3Dc%26d&session=${sid}`);
    const params = new URLSearchParams(link.split('?')[1]);
    expect(parsePushed(params)).toEqual([{ kind: 'url', value: 'http://203.0.113.9/a?b=c&d' }]);
    expect(parseSessions(params)).toEqual([sid]);
    const bad = new URLSearchParams();
    bad.append('ioc', `script:${HOSTILE.markup}`);
    bad.append('ioc', 'address:');
    bad.append('session', HOSTILE.scriptUrl);
    expect(parsePushed(bad)).toEqual([]);
    expect(parseSessions(bad)).toEqual([]);
    expect(paths.feed('fed_a/b')).toBe('/sharing/feeds/fed_a%2Fb');
    expect(paths.newDisclosure({ novelty: 'nov_1', sessions: [sid] })).toBe(
      `/sharing?tab=disclosures&new=1&novelty=nov_1&session=${sid}`,
    );
  });

  it('reads indicator lines with or without a kind, and session lists', () => {
    expect(parseLines('address:192.0.2.1\n\n http://203.0.113.5/x \n2001:db8::1', 'url')).toEqual([
      { kind: 'address', value: '192.0.2.1' },
      { kind: 'url', value: 'http://203.0.113.5/x' },
      { kind: 'url', value: '2001:db8::1' },
    ]);
    const sid = attackerSession().id;
    expect(parseSessionList(`${sid}, ${sid} nope`)).toEqual({ ids: [sid], invalid: ['nope'] });
    const s = testWorld()
      .sessions.slice(0, 3)
      .map((x) => x.summary);
    const ev = evidenceOf(s);
    expect(ev.evidence).toHaveLength(3);
    expect(ev.firstSeen).toBe([...s.map((x) => x.started_at)].sort()[0]);
  });

  it('canonicalises like the API in the mock guard rails', () => {
    expect(canonical({ kind: 'address', value: '192.0.2.010' })).toBeTypeOf('string');
    const net = canonical({ kind: 'network', value: '198.51.100.7/24' });
    expect(typeof net !== 'string' && net.value).toBe('198.51.100.0/24');
    const dom = canonical({ kind: 'domain', value: 'Payload.Example.' });
    expect(typeof dom !== 'string' && dom.value).toBe('payload.example');
  });
});

describe('Feeds', () => {
  it('lists feeds from the API, with the query and the tab in the URL', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: '/sharing?feeds.q=audience%3Aexternal' });
    const grid = await screen.findByRole('grid', { name: 'Feeds' });
    await within(grid).findByText('CTI partner exchange');
    expect(within(grid).queryByText('Firewall block list')).not.toBeInTheDocument();
    expect(within(grid).getByText('Pending approval')).toBeInTheDocument();
    await user.click(screen.getByRole('tab', { name: 'Allow-list' }));
    await waitFor(() => expect(router.state.location.search).toContain('tab=allow'));
    await screen.findByRole('grid', { name: 'Allow-list' });
  });

  it('offers no sort the server cannot make', async () => {
    renderApp({ path: paths.sharing, roles: ['intel'] });
    const grid = await screen.findByRole('grid', { name: 'Feeds' });
    const audience = within(grid).getByRole('columnheader', { name: 'Audience' });
    expect(within(audience).queryByRole('button')).toBeNull();
  });

  it('shows the API’s filter errors', async () => {
    renderApp({ path: '/sharing?feeds.q=nope%3A1' });
    const errors = await screen.findByRole('alert', { name: 'Query errors' });
    expect(errors).toHaveTextContent(/nope/);
  });

  it('renders the unavailable state without the sharing API', async () => {
    const runtime = testRuntime({
      modules: discoverModuleMocks().filter((m) => m.id !== 'sharing'),
    });
    renderApp({ path: '/sharing', runtime });
    const title = await screen.findByText('Not available yet');
    expect(title.closest('[data-unavailable]')).not.toBeNull();
  });

  it('disables creating a feed for a viewer, with the reason', async () => {
    renderApp({ path: '/sharing', roles: ['viewer'] });
    const button = await screen.findByRole('button', { name: 'Create a feed' });
    expect(button).toBeDisabled();
    expect(button.getAttribute('title')).toBeTruthy();
  });

  it('renders a hostile feed description as text', async () => {
    const runtime = testRuntime();
    const f = await feedNamed(runtime, 'Proxy block list');
    renderApp({ path: paths.feed(f.id), runtime });
    await screen.findByRole('heading', { level: 1, name: 'Proxy block list' });
    expect(screen.getByText(`Payload hosts fetched by attackers. ${HOSTILE.markup}`)).toBeVisible();
    await screen.findByRole('grid', { name: 'Feed entries' });
    expectInert();
  });

  it('requests external publication: the feed is pending and its requester cannot approve', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: '/sharing' });
    await user.click(await screen.findByRole('button', { name: 'Create a feed' }));
    const dialog = await screen.findByRole('dialog', { name: 'Create a feed' });
    await user.type(within(dialog).getByLabelText('Name'), 'Partner block list');
    await user.selectOptions(within(dialog).getByLabelText('Audience'), 'external');
    await user.type(within(dialog).getByLabelText('Recipient (organisation)'), 'Partner (example)');
    await user.type(
      within(dialog).getByLabelText(/Why it is published outside/),
      'Agreed in the sharing agreement.',
    );
    await user.click(within(dialog).getByRole('button', { name: 'Request external publication' }));
    await waitFor(() => expect(router.state.location.pathname).toMatch(/^\/sharing\/feeds\/fed_/));
    await screen.findByRole('heading', { level: 1, name: 'Partner block list' });
    expect(screen.getByRole('alert', { name: 'Publication pending' })).toBeVisible();
    const approve = screen.getByRole('button', { name: 'Approve' });
    expect(approve).toBeDisabled();
    expect(approve).toHaveAttribute('title', 'You requested it: a different person must decide');
  });

  it('files a shared approval request when the API answers approval_required', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime({ roles: ['admin'] });
    const real = runtime.transport.call.bind(runtime.transport);
    const call = vi.spyOn(runtime.transport, 'call').mockImplementation(((
      op: string,
      args: unknown,
    ) =>
      op === 'createFeed'
        ? Promise.reject(
            new ApiError({
              status: 409,
              code: 'approval_required',
              title: 'Approval required',
              operationId: 'createFeed',
            }),
          )
        : real(op as never, args as never)) as typeof runtime.transport.call);
    renderApp({ path: '/sharing', runtime });
    await user.click(await screen.findByRole('button', { name: 'Create a feed' }));
    const dialog = await screen.findByRole('dialog', { name: 'Create a feed' });
    await user.type(within(dialog).getByLabelText('Name'), 'Partner list');
    await user.selectOptions(within(dialog).getByLabelText('Audience'), 'external');
    await user.type(within(dialog).getByLabelText('Recipient (organisation)'), 'Partner (example)');
    await user.type(within(dialog).getByLabelText(/Why it is published outside/), 'Agreement.');
    await user.click(within(dialog).getByRole('button', { name: 'Request external publication' }));
    expect(await within(dialog).findByRole('note', { name: 'Approval requested' })).toBeVisible();
    const filed = call.mock.calls.find((c) => c[0] === 'createApproval')?.[1] as {
      body: { kind: string; object_id: string; reason: string };
    };
    expect(filed.body).toMatchObject({
      kind: 'feed.external_publication',
      object_id: 'feed:Partner list',
      reason: 'Agreement.',
    });
    const link = within(dialog).getByRole('link', { name: 'Open the approval request' });
    expect(link.getAttribute('href')).toMatch(/^\/admin\/approvals\/apv_/);
  });

  it('shows the API’s field errors when creating a feed', async () => {
    const user = userEvent.setup();
    const { router } = renderApp({ path: '/sharing' });
    await user.click(await screen.findByRole('button', { name: 'Create a feed' }));
    const dialog = await screen.findByRole('dialog', { name: 'Create a feed' });
    await user.type(within(dialog).getByLabelText('Name'), 'Short-lived');
    const ttl = within(dialog).getByLabelText('Longest lifetime (days)');
    await user.clear(ttl);
    await user.type(ttl, '0');
    await user.click(within(dialog).getByRole('button', { name: 'Create feed' }));
    await waitFor(() => expect(ttl).toHaveAttribute('aria-invalid', 'true'));
    expect(router.state.location.pathname).toBe('/sharing');
  });

  it('approves another person’s external publication with the entity tag read', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime();
    const f = await feedNamed(runtime, 'CTI partner exchange');
    const call = vi.spyOn(runtime.transport, 'call');
    renderApp({ path: paths.feed(f.id), runtime });
    await user.click(await screen.findByRole('button', { name: 'Approve' }));
    const dialog = await screen.findByRole('dialog', {
      name: 'Approve publishing this feed outside?',
    });
    await user.type(within(dialog).getByLabelText(/Comment/), 'Recipient checked.');
    await user.click(within(dialog).getByRole('button', { name: 'Approve' }));
    await waitFor(() =>
      expect(screen.queryByRole('dialog', { name: /Approve publishing/ })).not.toBeInTheDocument(),
    );
    const sent = call.mock.calls.find((c) => c[0] === 'decideFeedPublication')?.[1] as {
      ifMatch?: string;
      body?: unknown;
    };
    expect(sent.ifMatch).toBe(f.etag);
    expect(sent.body).toEqual({ verdict: 'approve', comment: 'Recipient checked.' });
    const header = screen.getByRole('heading', { level: 1 }).closest('header') ?? document.body;
    await within(header).findByText('Active');
    expect(
      await within(screen.getByLabelText('Approval request')).findByText('Recipient checked.'),
    ).toBeVisible();
  });

  it('refuses a decision on a stale copy (412) and reloads it', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime();
    const f = await feedNamed(runtime, 'CTI partner exchange');
    renderApp({ path: paths.feed(f.id), runtime });
    const approve = await screen.findByRole('button', { name: 'Approve' });
    await runtime.transport.call('decideFeedPublication', {
      path: { id: f.id },
      body: { verdict: 'reject', comment: 'Changed elsewhere.' },
      ifMatch: f.etag,
    });
    await user.click(approve);
    const dialog = await screen.findByRole('dialog', { name: /Approve publishing/ });
    await user.click(within(dialog).getByRole('button', { name: 'Approve' }));
    expect(await within(dialog).findByText(/It changed since you loaded it/)).toBeVisible();
    const header = screen.getByRole('heading', { level: 1 }).closest('header') ?? document.body;
    await within(header).findByText('Rejected');
  });
});

describe('Adding entries', () => {
  it('pushes indicators to a feed and shows the API’s answer line by line (W1)', async () => {
    const user = userEvent.setup();
    const attacker = attackerSession();
    const scanner = ALLOW_LISTED;
    const link = paths.publishIndicators(
      [
        { kind: 'address', value: attacker.ip },
        { kind: 'address', value: scanner },
        { kind: 'address', value: '10.1.2.3' },
      ],
      [attacker.id],
    );
    const { router } = renderApp({ path: link });
    const banner = await screen.findByRole('note', { name: 'Indicators to publish' });
    expect(banner).toHaveTextContent('3 indicators, justified by 1 session');
    const grid = await screen.findByRole('grid', { name: 'Feeds' });
    await user.click(await within(grid).findByText('Firewall block list'));
    await waitFor(() => expect(router.state.location.pathname).toMatch(/^\/sharing\/feeds\/fed_/));
    const dialog = await screen.findByRole('dialog', {
      name: 'Add entries to Firewall block list',
    });
    expect(within(dialog).getByLabelText('Indicators')).toHaveValue(
      `address:${attacker.ip}\naddress:${scanner}\naddress:10.1.2.3`,
    );
    await within(dialog).findByText(/1 of 1 sessions found/);
    const submit = within(dialog).getByRole('button', { name: 'Submit 3 indicators' });
    await waitFor(() => expect(submit).toBeEnabled());
    await user.click(submit);
    const done = await screen.findByRole('dialog', {
      name: 'Entries submitted to Firewall block list',
    });
    const table = within(done).getByRole('table', { name: 'Submission result' });
    const rows = within(table).getAllByRole('row').slice(1);
    expect(rows[0]).toHaveTextContent(/Added|Merged into an existing entry/);
    expect(rows[1]).toHaveTextContent('Refused: On the allow-list');
    expect(rows[2]).toHaveTextContent('Refused: Protected range or name');
    expect(within(done).getByRole('link', { name: 'see the allow-list' })).toHaveAttribute(
      'href',
      '/sharing?tab=allow',
    );
    await user.click(within(done).getByRole('button', { name: 'Done' }));
    await waitFor(() => expect(router.state.location.search).not.toContain('ioc='));
  });

  it('shows the refusal when no session justifies an indicator', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime();
    const f = await feedNamed(runtime, 'Firewall block list');
    renderApp({ path: paths.feed(f.id), runtime });
    await user.click(await screen.findByRole('button', { name: 'Add entries' }));
    const dialog = await screen.findByRole('dialog', { name: /Add entries to/ });
    await user.type(within(dialog).getByLabelText('Indicators'), freeIp());
    expect(within(dialog).getByRole('note', { name: 'Evidence' })).toHaveTextContent(
      'No session named',
    );
    await user.click(within(dialog).getByRole('button', { name: 'Submit 1 indicator' }));
    const done = await screen.findByRole('dialog', { name: /Entries submitted/ });
    expect(within(done).getByRole('table', { name: 'Submission result' })).toHaveTextContent(
      'Refused: No session justifies it',
    );
  });

  it('disables adding entries to a rejected feed, with the reason', async () => {
    const runtime = testRuntime();
    const f = await feedNamed(runtime, 'Regional CERT feed');
    renderApp({ path: paths.feed(f.id), runtime });
    const button = await screen.findByRole('button', { name: 'Add entries' });
    expect(button).toBeDisabled();
    expect(button.getAttribute('title')).toMatch(/rejected/);
  });
});

describe('Allow-list', () => {
  it('renders hostile notes as text and adds an entry', async () => {
    const user = userEvent.setup();
    renderApp({ path: '/sharing?tab=allow' });
    const grid = await screen.findByRole('grid', { name: 'Allow-list' });
    await within(grid).findByText(`Partner portal. ${HOSTILE.attribute}`);
    expectInert();
    await user.click(screen.getByRole('button', { name: 'Add to the allow-list' }));
    const dialog = await screen.findByRole('dialog', { name: 'Add to the allow-list' });
    await user.selectOptions(within(dialog).getByLabelText('Matches'), 'network');
    await user.type(within(dialog).getByLabelText('Value'), '203.0.113.200');
    await user.click(within(dialog).getByRole('button', { name: 'Add' }));
    await waitFor(() =>
      expect(
        screen.queryByRole('dialog', { name: 'Add to the allow-list' }),
      ).not.toBeInTheDocument(),
    );
    await within(grid).findByText('203.0.113.200/32');
  });

  it('shows the API’s refusal of a value already listed', async () => {
    const user = userEvent.setup();
    renderApp({ path: '/sharing?tab=allow' });
    await user.click(await screen.findByRole('button', { name: 'Add to the allow-list' }));
    const dialog = await screen.findByRole('dialog', { name: 'Add to the allow-list' });
    await user.selectOptions(within(dialog).getByLabelText('Matches'), 'domain');
    const value = within(dialog).getByLabelText('Value');
    await user.type(value, 'cdn.example');
    await user.click(within(dialog).getByRole('button', { name: 'Add' }));
    await waitFor(() => expect(value).toHaveAttribute('aria-invalid', 'true'));
    expect(within(dialog).getByText('already on the allow-list')).toBeVisible();
  });
});

describe('Disclosures (W7)', () => {
  it('disables building a package without intel.write, with the reason', async () => {
    renderApp({ path: '/sharing?tab=disclosures' });
    const button = await screen.findByRole('button', { name: 'Build a disclosure package' });
    expect(button).toBeDisabled();
    expect(button.getAttribute('title')).toBeTruthy();
  });

  it('builds a package from a novelty link: pending, and its requester cannot approve', async () => {
    const user = userEvent.setup();
    const world = testWorld();
    const nov = world.novelty[0]?.id ?? '';
    const sid = attackerSession().id;
    const { router } = renderApp({
      path: paths.newDisclosure({ novelty: nov, sessions: [sid] }),
      roles: ['intel'],
    });
    const dialog = await screen.findByRole('dialog', { name: 'Build a disclosure package' });
    expect(within(dialog).getByLabelText(/Sessions behind it/)).toHaveValue(sid);
    const internals = within(dialog).getByLabelText(/Keep decoy addresses/);
    expect(internals).toBeDisabled();
    await user.type(within(dialog).getByLabelText('Recipient'), 'Gateway vendor PSIRT (example)');
    await user.type(within(dialog).getByLabelText('Reporter contact'), 'soc@soc.example');
    await user.type(within(dialog).getByLabelText('Title'), 'Crash in the login handler');
    await user.type(within(dialog).getByLabelText('Product'), 'Gateway (example)');
    await user.type(within(dialog).getByLabelText('Summary'), 'A crafted request crashes it.');
    await user.type(within(dialog).getByLabelText('Lab replay result'), 'Reproduced twice.');
    await user.type(within(dialog).getByLabelText(/Why it should be disclosed/), 'Unknown flaw.');
    await user.click(within(dialog).getByRole('button', { name: 'Build and request approval' }));
    await waitFor(() =>
      expect(router.state.location.pathname).toMatch(/^\/sharing\/disclosures\/dsc_/),
    );
    await screen.findByRole('heading', { level: 1, name: 'Crash in the login handler' });
    expect(screen.getByRole('alert', { name: 'Not sent' })).toBeVisible();
    const approve = screen.getByRole('button', { name: 'Approve' });
    expect(approve).toBeDisabled();
    expect(approve).toHaveAttribute('title', 'You requested it: a different person must decide');
  });

  it('shows the API’s field errors when building a package', async () => {
    const user = userEvent.setup();
    renderApp({ path: '/sharing?tab=disclosures&new=1', roles: ['intel'] });
    const dialog = await screen.findByRole('dialog', { name: 'Build a disclosure package' });
    await user.type(within(dialog).getByLabelText('Recipient'), 'Vendor (example)');
    await user.type(within(dialog).getByLabelText('Reporter contact'), 'soc@soc.example');
    await user.type(within(dialog).getByLabelText('Title'), 'Bad protocol');
    await user.type(within(dialog).getByLabelText('Product'), 'Product (example)');
    const protocol = within(dialog).getByLabelText('Protocol');
    await user.clear(protocol);
    await user.type(protocol, 'HTTP/2');
    await user.type(within(dialog).getByLabelText('Summary'), 'x');
    await user.type(within(dialog).getByLabelText('Lab replay result'), 'y');
    await user.type(within(dialog).getByLabelText(/Why it should be disclosed/), 'z');
    await user.click(within(dialog).getByRole('button', { name: 'Build and request approval' }));
    await waitFor(() => expect(protocol).toHaveAttribute('aria-invalid', 'true'));
  });

  it('rejects another person’s package with a recorded comment', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime({ roles: ['intel'] });
    const d = await disclosure(runtime, (x) => x.effective_state === 'pending_approval');
    renderApp({ path: paths.disclosure(d.id), runtime });
    await user.click(await screen.findByRole('button', { name: 'Reject' }));
    const dialog = await screen.findByRole('dialog', { name: 'Reject this disclosure?' });
    await user.type(within(dialog).getByLabelText(/Comment/), 'Needs a second lab run.');
    await user.click(within(dialog).getByRole('button', { name: 'Reject' }));
    const header = screen.getByRole('heading', { level: 1 }).closest('header') ?? document.body;
    await within(header).findByText('Rejected');
    expect(
      within(screen.getByLabelText('Approval request')).getByText('Needs a second lab run.'),
    ).toBeVisible();
  });

  it('shows what a package contains and withholds, hostile title as text, files saved through the API', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime();
    const d = await disclosure(runtime, (x) => x.effective_state === 'approved');
    const fetchFile = vi.spyOn(runtime.transport, 'fetchFile');
    vi.spyOn(URL, 'createObjectURL').mockImplementation(() => 'blob:mock');
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => undefined);
    renderApp({ path: paths.disclosure(d.id), runtime });
    expect(
      await screen.findByRole('heading', {
        level: 1,
        name: `Unexpected file write through the upload handler ${HOSTILE.markup}`,
      }),
    ).toBeInTheDocument();
    expectInert();
    const withheld = screen.getByLabelText('Withheld');
    expect(withheld).toHaveTextContent('Withheld: no decoy, sensor or internal name');
    expect(screen.getByLabelText('Delivery state')).toHaveTextContent(
      'Held inside the organisation',
    );
    const files = screen.getByRole('table', { name: 'Files of the package' });
    await user.click(within(files).getByRole('button', { name: 'Download report.md' }));
    await waitFor(() => expect(fetchFile).toHaveBeenCalled());
    expect(fetchFile.mock.calls[0]?.[0]).toBe('downloadObject');
    const report = d.package.files.find((f) => f.name === 'report.md');
    expect(fetchFile.mock.calls[0]?.[1]).toEqual({ path: { sha256: report?.sha256 } });
  });
});
