import { Eye, EyeOff } from 'lucide-react';
import { Fragment, useState, type ReactNode } from 'react';
import type { CredentialAttempt } from '@/api/schemas';
import { useAuth, usePermission } from '@/auth';
import { Button, Card, Dialog, describeApiError } from '@/components';
import { formatTimestamp } from '@/lib/format';
import { useRevealSecret } from './data';
import styles from './credentials.module.css';

const SECRET_TYPE_LABEL: Record<string, string> = {
  password: 'Password',
  plaintext: 'Password',
  plaintext_bytes: 'Password (bytes)',
  hash: 'Hash',
  challenge_response: 'Challenge and response',
  public_key: 'Public key (offered, not a secret)',
};

const str = (v: unknown): string | null => (typeof v === 'string' ? v : null);

/** Text of a secret field: as given, in monospace, never interpreted. */
function Value({ value }: { value: string | null }) {
  if (value === null || value === '') return <>—</>;
  return <span className={`${styles.mono} ${styles.note}`}>{value}</span>;
}

/** The primary value of a revealed secret, announced as the clear secret. */
function ClearValue({ text }: { text: string }) {
  return (
    <output aria-label="Clear secret" className={`${styles.mono} ${styles.note}`}>
      {text}
    </output>
  );
}

/**
 * Renders a revealed secret as text only: whatever the attacker typed is data, never markup.
 * The API answers in rsh-credintel's form (`type`: `password`, `challenge_response`, `hash`,
 * `public_key`); the older captured form (`kind`) is still read. Anything else is shown as JSON
 * text.
 */
function SecretValue({ secret }: { secret: unknown }) {
  const s = (typeof secret === 'object' && secret !== null ? secret : {}) as Record<
    string,
    unknown
  >;
  const type = str(s.type) ?? str(s.kind) ?? 'unknown';
  const form = SECRET_TYPE_LABEL[type] ?? type;
  let rows: (readonly [string, ReactNode])[];
  switch (type) {
    case 'password': {
      const text = str(s.text);
      const hex = str(s.hex);
      rows = [
        [
          'Clear text',
          text !== null ? (
            <ClearValue text={text} />
          ) : (
            <span className={styles.muted}>Not valid UTF-8: see the bytes</span>
          ),
        ],
        ['Bytes (hex)', text === null && hex ? <ClearValue text={hex} /> : <Value value={hex} />],
      ];
      break;
    }
    case 'hash': {
      const text = str(s.text);
      const hex = str(s.hex);
      // Older form: `value`.
      const value = str(s.value);
      rows = [
        ['Scheme', <Value value={str(s.scheme)} />],
        ['Hash', <ClearValue text={text ?? value ?? hex ?? ''} />],
        ...(hex && (text ?? value) ? [['Bytes (hex)', <Value value={hex} />] as const] : []),
      ];
      break;
    }
    case 'challenge_response': {
      const crackable = str(s.crackable);
      rows = [
        ['Scheme', <Value value={str(s.scheme)} />],
        ['Challenge (hex)', <Value value={str(s.challenge)} />],
        ['Response (hex)', <Value value={str(s.response)} />],
        [
          'Offline-cracking line',
          crackable !== null ? (
            <ClearValue text={crackable} />
          ) : (
            <span className={styles.muted}>None</span>
          ),
        ],
      ];
      break;
    }
    case 'public_key':
      rows = [
        ['Algorithm', <Value value={str(s.algorithm)} />],
        ['Fingerprint (SHA-256)', <ClearValue text={str(s.fingerprint_sha256) ?? ''} />],
        ['Key (hex)', <Value value={str(s.blob)} />],
      ];
      break;
    case 'plaintext':
      rows = [['Clear text', <ClearValue text={str(s.password) ?? ''} />]];
      break;
    default:
      rows = [['Clear text', <ClearValue text={JSON.stringify(secret)} />]];
  }
  return (
    <dl className={styles.dl}>
      <dt>Form</dt>
      <dd>{form}</dd>
      {rows.map(([label, value]) => (
        <Fragment key={label}>
          <dt>{label}</dt>
          <dd>{value}</dd>
        </Fragment>
      ))}
    </dl>
  );
}

/**
 * The clear secret of an attempt, under a named grant only (`credentials.cleartext`). The page
 * shows the keyed hash everywhere else. Revealing asks for confirmation and names the grant the
 * API records the reveal under (its reason and expiry). The answer comes from
 * `useSecretMutation`: it lives in this component, is never cached, and is dropped on hide or
 * navigation.
 */
export function SecretReveal({ attempt }: { attempt: CredentialAttempt }) {
  const perm = usePermission('credentials.cleartext');
  const { identity } = useAuth();
  const grant = identity?.grants.find((g) => g.permission === 'credentials.cleartext') ?? null;
  const secret = useRevealSecret();
  const [confirming, setConfirming] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const revealed = secret.result?.body ?? null;

  const reveal = async () => {
    setError(null);
    try {
      await secret.reveal({ path: { id: attempt.id } });
      setConfirming(false);
    } catch (err) {
      const d = describeApiError(err);
      setError(`${d.title}. ${d.message}`);
    }
  };

  return (
    <Card
      title="Clear text"
      subtitle="Shown here only, under a named grant; every reveal is audited"
      actions={
        revealed ? (
          <Button size="sm" icon={<EyeOff size={14} aria-hidden="true" />} onClick={secret.clear}>
            Hide
          </Button>
        ) : (
          <Button
            size="sm"
            icon={<Eye size={14} aria-hidden="true" />}
            disabled={!perm.allowed}
            title={perm.allowed ? undefined : perm.reason}
            onClick={() => setConfirming(true)}
          >
            Reveal clear text…
          </Button>
        )
      }
    >
      {revealed ? (
        <div className={styles.form}>
          <SecretValue secret={revealed.secret} />
          <p className={styles.muted}>
            Revealed under grant <span className={styles.mono}>{revealed.grant ?? '—'}</span>
            {revealed.grant_expires_at
              ? `, valid until ${formatTimestamp(revealed.grant_expires_at)}`
              : ''}
            . Leaving this page drops it.
          </p>
        </div>
      ) : (
        <p className={styles.muted}>
          {perm.allowed
            ? 'The secret stays hidden until you reveal it.'
            : `${perm.reason || 'Needs a named grant for credentials.cleartext.'} The keyed hash above is enough to find the same secret elsewhere.`}
        </p>
      )}
      {confirming && (
        <Dialog
          open
          onClose={() => setConfirming(false)}
          title="Reveal the clear secret?"
          description="The API records the reveal in the audit log with your named grant before it decrypts the secret."
          footer={
            <>
              <Button variant="ghost" onClick={() => setConfirming(false)}>
                Cancel
              </Button>
              <Button variant="primary" loading={secret.isPending} onClick={() => void reveal()}>
                Reveal
              </Button>
            </>
          }
        >
          <div className={styles.form}>
            {grant ? (
              <dl className={styles.dl}>
                <dt>Grant</dt>
                <dd className={styles.mono}>{grant.id}</dd>
                <dt>Reason recorded</dt>
                <dd className={styles.note}>{grant.reason}</dd>
                <dt>Expires</dt>
                <dd>{formatTimestamp(grant.expires_at)}</dd>
              </dl>
            ) : (
              <p className={styles.muted}>No active named grant was found for your session.</p>
            )}
            <p className={styles.muted}>
              Attempt by <span className={styles.mono}>{attempt.username}</span> at{' '}
              {formatTimestamp(attempt.at)}.
            </p>
            {error && (
              <p className={styles.errors} role="alert">
                {error}
              </p>
            )}
          </div>
        </Dialog>
      )}
    </Card>
  );
}
