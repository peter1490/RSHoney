import { screen, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from '@/api';
import { HOSTILE } from '@/api/mock';
import type * as S from '@/api/schemas';
import type { MockSession } from '@/api/mock/world';
import { answerWith } from '@/test/answers';
import { renderApp, testRuntime, testWorld, type TestRuntime } from '@/test/utils';

afterEach(() => {
  vi.restoreAllMocks();
});

/** A session the recorder sealed a manifest for. */
function recordedSession(): MockSession {
  const s = testWorld().sessions.find((x) => !x.hostile && !!x.summary.capture_sha256);
  if (!s) throw new Error('no recorded session');
  return s;
}

/** A session with no recording at all. */
function unrecordedSession(): MockSession {
  const s = testWorld().sessions.find((x) => !x.hostile && !x.summary.capture_sha256);
  if (!s) throw new Error('no session without a recording');
  return s;
}

async function openCustody(
  s: MockSession,
  runtime: TestRuntime = testRuntime({ roles: ['auditor'] }),
) {
  renderApp({ path: `/sessions/${s.summary.id}?tab=evidence`, runtime });
  return screen.findByRole('region', { name: 'Custody record' });
}

/** The recording of a custody answer, changed. */
function withRecording(change: (r: S.RecordingCustody) => S.RecordingCustody) {
  const runtime = testRuntime({ roles: ['auditor'] });
  answerWith(runtime, 'getSessionCustody', (c) => {
    if (!c.recording) throw new Error('no recording');
    return { ...c, recording: change(c.recording) };
  });
  return runtime;
}

const HEX = 'a'.repeat(64);

describe('Custody record', () => {
  it('shows the seal, the chain, the artifacts and every audit entry of the session', async () => {
    const s = recordedSession();
    const runtime = testRuntime({ roles: ['auditor'] });
    const answer = (
      await runtime.transport.call('getSessionCustody', { path: { id: s.summary.id } })
    ).body;
    const card = await openCustody(s, runtime);
    const c = within(card);
    expect(await c.findByText('Manifest digest verified')).toBeInTheDocument();
    expect(c.getAllByText('Seal valid, key not pinned').length).toBeGreaterThan(0);
    expect(c.getByText(/the deployment configures no trust anchor/)).toBeInTheDocument();
    expect(c.getByText(answer.recording?.seal?.key_id ?? 'no key')).toBeInTheDocument();
    expect(c.getByText(answer.recording?.manifest_sha256 ?? 'no digest')).toBeInTheDocument();
    expect(c.getByRole('button', { name: 'Copy the manifest digest' })).toBeInTheDocument();
    const artifacts = c.getByRole('table', { name: 'Recorded artifacts' });
    expect(within(artifacts).getByText('wire.pcapng')).toBeInTheDocument();
    expect(within(artifacts).getByText('Held')).toBeInTheDocument();
    const trail = c.getByRole('list', { name: 'Custody record' });
    expect(within(trail).getAllByRole('listitem')).toHaveLength(answer.audit.length);
    expect(within(trail).getByText('evidence.download')).toBeInTheDocument();
    expect(within(trail).getAllByText('success')).toHaveLength(answer.audit.length);
    // The manifest's nanosecond times are read as times, not shown as raw text.
    expect(c.queryByText(/\.\d{9}Z/)).toBeNull();
    expect(c.queryByRole('alert')).toBeNull();
  });

  it('opens the audit log on the session and on its recording, for who may read it', async () => {
    const s = recordedSession();
    const card = await openCustody(s);
    await within(card).findByText('Manifest digest verified');
    const link = within(card).getByRole('link', { name: 'Open in the audit log' });
    const href = decodeURIComponent(link.getAttribute('href') ?? '');
    expect(href).toMatch(/^\/admin\/audit\?/);
    expect(href).toContain(s.summary.id);
    expect(href).toContain(s.summary.capture_sha256 ?? 'no digest');
  });

  it('says why the audit log is closed to who may not read it', async () => {
    const card = await openCustody(recordedSession(), testRuntime({ roles: ['analyst'] }));
    await within(card).findByText('Manifest digest verified');
    expect(within(card).queryByRole('link', { name: 'Open in the audit log' })).toBeNull();
    const button = within(card).getByRole('button', { name: 'Open in the audit log' });
    expect(button).toBeDisabled();
    expect(button.getAttribute('title')).toMatch(/^Your roles do not include/);
  });

  it.each([
    ['trusted', 'Seal verified, trusted key', /one of the configured trust anchors/],
    ['untrusted_key', 'Seal by an untrusted key', /not among the configured trust anchors/],
    ['invalid', 'Seal invalid', /altered after sealing/],
    ['unsealed', 'Not sealed', /carries no seal/],
  ] as const)('names a %s seal', async (status, label, meaning) => {
    const runtime = withRecording((r) => ({
      ...r,
      seal: status === 'invalid' ? { status, problem: 'signature mismatch' } : { status },
    }));
    const card = await openCustody(recordedSession(), runtime);
    const seal = await within(card).findByRole('region', { name: 'Seal' });
    expect(within(seal).getByText(label)).toBeInTheDocument();
    expect(within(seal).getByText(meaning)).toBeInTheDocument();
    if (status === 'invalid')
      expect(within(seal).getByText('signature mismatch')).toBeInTheDocument();
  });

  it('says so when no seal check or no chain position came', async () => {
    const card = await openCustody(
      recordedSession(),
      withRecording((r) => ({ ...r, seal: null, chain: null })),
    );
    expect(await within(card).findByText('The API reported no seal check.')).toBeInTheDocument();
    expect(within(card).getByText('No chain position is recorded.')).toBeInTheDocument();
  });

  it.each([
    ['is not held', { previous_held: false, previous_links: true }],
    ['does not link back', { previous_held: true, previous_links: false }],
  ])('raises a broken chain when the previous manifest %s', async (_case, broken) => {
    const card = await openCustody(
      recordedSession(),
      withRecording((r) => ({
        ...r,
        chain: { decoy_id: 'edge-1', sequence: 7, prev_manifest_sha256: HEX, ...broken },
      })),
    );
    const alert = await within(card).findByRole('alert', { name: 'Chain broken' });
    expect(alert).toHaveTextContent('missing or does not link back');
  });

  it('does not call the first manifest of a decoy a broken chain', async () => {
    const card = await openCustody(
      recordedSession(),
      withRecording((r) => ({
        ...r,
        chain: { decoy_id: 'edge-1', sequence: 0, previous_held: null, previous_links: null },
      })),
    );
    expect(await within(card).findByText('First manifest of the decoy')).toBeInTheDocument();
    expect(within(card).queryByRole('alert', { name: 'Chain broken' })).toBeNull();
  });

  it('shows every integrity failure of a recording', async () => {
    const card = await openCustody(
      recordedSession(),
      withRecording((r) => ({
        ...r,
        digest_verified: false,
        recording_truncated: true,
        storage_failures: 3,
        problem: 'the manifest is not valid JSON',
        manifest_session_id: 'ses_01900000000000000000000000',
      })),
    );
    const checks = await within(card).findByText('Manifest digest does not match');
    expect(checks).toBeInTheDocument();
    expect(within(card).getByText('Recording cut by a limit')).toBeInTheDocument();
    expect(within(card).getByText('3 storage failures')).toBeInTheDocument();
    expect(within(card).getByRole('alert', { name: 'Manifest problem' })).toHaveTextContent(
      'the manifest is not valid JSON',
    );
    expect(
      within(card).getByRole('alert', { name: 'Manifest of another session' }),
    ).toHaveTextContent('ses_01900000000000000000000000');
    expect(within(card).queryByText('Manifest digest verified')).toBeNull();
  });

  it('says a manifest the object store does not hold is missing', async () => {
    const card = await openCustody(
      recordedSession(),
      withRecording((r) => ({ ...r, held: false, digest_verified: false })),
    );
    expect(await within(card).findByText('Manifest not in the object store')).toBeInTheDocument();
    expect(within(card).queryByText('Manifest digest does not match')).toBeNull();
  });

  it('marks artifacts that are not held, cut or withheld, and a list that is cut', async () => {
    const card = await openCustody(
      recordedSession(),
      withRecording((r) => ({
        ...r,
        artifacts_truncated: true,
        artifacts: [
          {
            name: HOSTILE.attribute,
            kind: 'body',
            media_type: HOSTILE.markup,
            sha256: HEX,
            size: 10,
            held: false,
            truncated: true,
            withheld: 'credential_session',
          },
        ],
      })),
    );
    const table = await within(card).findByRole('table', { name: 'Recorded artifacts' });
    for (const text of ['Not held', 'Cut by a limit', 'Withheld'])
      expect(within(table).getByText(text)).toBeInTheDocument();
    expect(within(table).queryByText('Held', { exact: true })).toBeNull();
    // The name and media type are the recorder's, from attacker traffic: text only.
    expect(within(table).getByText(HOSTILE.attribute)).toBeInTheDocument();
    expect(within(table).getByText(HOSTILE.markup)).toBeInTheDocument();
    expect(card.querySelector('img, script, [onerror]')).toBeNull();
    expect(within(card).getByText(/credentials\.cleartext/)).toBeInTheDocument();
    expect(within(card).getByText(/more artifacts than shown/)).toBeInTheDocument();
  });

  it('says so when the manifest lists no artifact', async () => {
    const card = await openCustody(
      recordedSession(),
      withRecording((r) => ({ ...r, artifacts: [] })),
    );
    expect(await within(card).findByText('The manifest lists no artifact')).toBeInTheDocument();
  });

  it('says a session without a manifest has nothing to verify', async () => {
    const card = await openCustody(unrecordedSession());
    expect(
      await within(card).findByText(/reported no manifest for this session/),
    ).toBeInTheDocument();
    expect(within(card).queryByRole('region', { name: 'Seal' })).toBeNull();
  });

  it('says when nothing was recorded about access, and when the trail is cut', async () => {
    const runtime = testRuntime({ roles: ['auditor'] });
    answerWith(runtime, 'getSessionCustody', (c) => ({ ...c, audit: [], audit_truncated: true }));
    const card = await openCustody(recordedSession(), runtime);
    expect(
      await within(card).findByText('No access to this session is recorded yet'),
    ).toBeInTheDocument();
    expect(within(card).getByText(/the audit log has them all/)).toBeInTheDocument();
  });

  it('shows the refusal and retries when the custody record cannot be read', async () => {
    const runtime = testRuntime({ roles: ['auditor'] });
    const real = runtime.transport.call.bind(runtime.transport) as (
      ...a: unknown[]
    ) => Promise<unknown>;
    let failures = 1;
    runtime.transport.call = ((...a: unknown[]) => {
      if (a[0] === 'getSessionCustody' && failures-- > 0)
        return Promise.reject(
          new ApiError({
            status: 503,
            code: 'unavailable',
            title: 'Service unavailable',
            operationId: 'getSessionCustody',
          }),
        );
      return real(...a);
    }) as typeof runtime.transport.call;
    const card = await openCustody(recordedSession(), runtime);
    const retry = await within(card).findByRole('button', { name: /retry|try again/i });
    retry.click();
    expect(await within(card).findByText('Manifest digest verified')).toBeInTheDocument();
  });
});
