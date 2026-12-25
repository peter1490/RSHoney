import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { HOSTILE } from '@/api/mock';
import type { Permission, Role } from '@/api/schemas';
import { answerWith } from '@/test/answers';
import { renderApp, testRuntime, testWorld } from '@/test/utils';

afterEach(() => {
  vi.restoreAllMocks();
});

const GRANTED = { roles: ['intel'] as Role[], grants: ['credentials.cleartext'] as Permission[] };

const withSecret = testWorld().sessions.find(
  (s) => !s.hostile && (s.summary.credential_count ?? 0) > 0,
);
if (!withSecret) throw new Error('no session with a credential');

/** Reveals an attempt whose revealed secret is `secret`, and returns the card. */
async function reveal(secret: unknown) {
  const user = userEvent.setup();
  const runtime = testRuntime(GRANTED);
  const attempt = (
    await runtime.transport.call('listCredentialAttempts', {
      query: { q: 'secret_kind:plaintext', limit: 1 },
    })
  ).body.items[0];
  if (!attempt) throw new Error('no plaintext attempt');
  answerWith(runtime, 'revealCredentialSecret', (r) => ({ ...r, secret }));
  renderApp({ path: `/credentials/attempts/${attempt.id}`, runtime });
  await user.click(await screen.findByRole('button', { name: 'Reveal clear text…' }));
  const dialog = await screen.findByRole('dialog', { name: 'Reveal the clear secret?' });
  await user.click(within(dialog).getByRole('button', { name: 'Reveal' }));
  const card = await screen.findByRole('region', { name: 'Clear text' });
  await within(card).findByRole('button', { name: 'Hide' });
  return { card, user };
}

/** The value shown under a label of the revealed secret. */
const row = (card: HTMLElement, label: string) =>
  within(card).getByText(label, { selector: 'dt' }).nextElementSibling as HTMLElement;

const secretText = (card: HTMLElement) =>
  within(card).getByRole('status', { name: 'Clear secret' }).textContent;

describe('A revealed secret, in each form the API answers', () => {
  it('shows a password as text, with its bytes', async () => {
    const { card } = await reveal({ type: 'password', text: 'Winter2026!', hex: '57696e' });
    expect(row(card, 'Form')).toHaveTextContent('Password');
    expect(secretText(card)).toBe('Winter2026!');
    expect(row(card, 'Bytes (hex)')).toHaveTextContent('57696e');
  });

  it('shows the bytes of a password that is not valid UTF-8 as the secret', async () => {
    const { card } = await reveal({ type: 'password', text: null, hex: 'fffe00' });
    expect(row(card, 'Clear text')).toHaveTextContent('Not valid UTF-8: see the bytes');
    expect(secretText(card)).toBe('fffe00');
  });

  it('shows a challenge and response with its offline-cracking line', async () => {
    const { card } = await reveal({
      type: 'challenge_response',
      scheme: 'ntlmv2',
      challenge: '0011223344556677',
      response: 'aabbccdd',
      crackable: 'user::DOMAIN:0011223344556677:aabbccdd',
    });
    expect(row(card, 'Form')).toHaveTextContent('Challenge and response');
    expect(row(card, 'Scheme')).toHaveTextContent('ntlmv2');
    expect(row(card, 'Challenge (hex)')).toHaveTextContent('0011223344556677');
    expect(row(card, 'Response (hex)')).toHaveTextContent('aabbccdd');
    expect(secretText(card)).toBe('user::DOMAIN:0011223344556677:aabbccdd');
  });

  it('says a challenge without a cracking line has none', async () => {
    const { card } = await reveal({
      type: 'challenge_response',
      scheme: 'digest-md5',
      challenge: '01',
      response: '02',
      crackable: null,
    });
    expect(row(card, 'Offline-cracking line')).toHaveTextContent('None');
    expect(within(card).queryByRole('status', { name: 'Clear secret' })).toBeNull();
  });

  it('shows a password hash sent as such, with its scheme and bytes', async () => {
    const { card } = await reveal({
      type: 'hash',
      scheme: 'sha512-crypt',
      text: '$6$salt$digest',
      hex: '243624',
    });
    expect(row(card, 'Form')).toHaveTextContent('Hash');
    expect(secretText(card)).toBe('$6$salt$digest');
    expect(row(card, 'Bytes (hex)')).toHaveTextContent('243624');
  });

  it('calls an offered public key what it is, not a secret', async () => {
    const { card } = await reveal({
      type: 'public_key',
      algorithm: 'ssh-ed25519',
      fingerprint_sha256: 'SHA256:abcdef',
      blob: '0000000b7373682d65643235353139',
    });
    expect(row(card, 'Form')).toHaveTextContent('Public key (offered, not a secret)');
    expect(row(card, 'Algorithm')).toHaveTextContent('ssh-ed25519');
    expect(secretText(card)).toBe('SHA256:abcdef');
    expect(row(card, 'Key (hex)')).toHaveTextContent('0000000b7373682d65643235353139');
  });

  it('still reads the older captured form', async () => {
    const { card } = await reveal({ kind: 'plaintext', password: 'hunter2' });
    expect(row(card, 'Form')).toHaveTextContent('Password');
    expect(secretText(card)).toBe('hunter2');
  });

  it('shows a form it does not know as text, and hostile values stay text', async () => {
    const { card } = await reveal({ type: HOSTILE.markup, value: HOSTILE.scriptUrl });
    expect(row(card, 'Form')).toHaveTextContent(HOSTILE.markup);
    expect(secretText(card)).toBe(
      JSON.stringify({ type: HOSTILE.markup, value: HOSTILE.scriptUrl }),
    );
    expect(document.querySelector('img, script, [onerror]')).toBeNull();
  });

  it('forgets the secret when it is hidden', async () => {
    const { card, user } = await reveal({ type: 'password', text: 'Winter2026!', hex: '57' });
    await user.click(within(card).getByRole('button', { name: 'Hide' }));
    expect(within(card).queryByRole('status', { name: 'Clear secret' })).toBeNull();
    expect(within(card).queryByText('Winter2026!')).toBeNull();
    expect(within(card).getByRole('button', { name: 'Reveal clear text…' })).toBeEnabled();
  });
});
