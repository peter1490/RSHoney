import { useState } from 'react';
import { useNotConfigured } from '@/api';
import type { IntegrationKind, IntegrationSpec, IntegrationView } from '@/api/schemas';
import {
  Button,
  Checkbox,
  Field,
  NotConfiguredNotice,
  Select,
  TextInput,
  Textarea,
} from '@/components';
import { formatTimestamp } from '@/lib/format';
import { INTEGRATION_KINDS } from './catalog';
import { styles } from './ui';

export const INTEGRATION_KIND_LABEL: Record<IntegrationKind, string> = {
  siem: 'SIEM',
  soar: 'SOAR',
  edr: 'EDR',
  firewall: 'Firewall',
  cti: 'CTI platform',
  chat: 'Chat',
  email: 'E-mail',
  ticketing: 'Ticketing',
  webhook: 'Webhook',
};

/** `key=value` lines to settings; lines without `=` are reported. */
export function parseSettings(text: string): { settings: Record<string, string>; bad: string[] } {
  const settings: Record<string, string> = {};
  const bad: string[] = [];
  for (const raw of text.split('\n')) {
    const line = raw.trim();
    if (!line) continue;
    const i = line.indexOf('=');
    if (i <= 0) {
      bad.push(line);
      continue;
    }
    settings[line.slice(0, i).trim()] = line.slice(i + 1).trim();
  }
  return { settings, bad };
}

interface SecretEdit {
  /** Name of the secret. */
  name: string;
  /** New value ('' keeps the current one). */
  value: string;
  remove: boolean;
}

/**
 * The fields of an integration. Secrets are write-only: the current ones are listed by name
 * with when they were set; a value typed here replaces one, and nothing typed keeps it. The
 * form never shows a secret value, and the API never returns one.
 */
export function IntegrationForm({
  initial,
  submitLabel,
  busy,
  onSubmit,
  onCancel,
}: {
  initial: IntegrationView | null;
  submitLabel: string;
  busy?: boolean;
  onSubmit: (spec: IntegrationSpec) => void;
  onCancel?: () => void;
}) {
  const [name, setName] = useState(initial?.name ?? '');
  const [kind, setKind] = useState<IntegrationKind>(initial?.kind ?? 'siem');
  const [endpoint, setEndpoint] = useState(initial?.endpoint ?? '');
  const [enabled, setEnabled] = useState(initial?.enabled ?? true);
  const [forward, setForward] = useState(initial?.forward_audit ?? false);
  const [settingsText, setSettingsText] = useState(
    Object.entries(initial?.settings ?? {})
      .map(([k, v]) => `${k}=${v}`)
      .join('\n'),
  );
  const [secrets, setSecrets] = useState<SecretEdit[]>(
    Object.keys(initial?.secrets ?? {}).map((n) => ({ name: n, value: '', remove: false })),
  );
  const [newName, setNewName] = useState('');
  const [newValue, setNewValue] = useState('');
  const { settings, bad } = parseSettings(settingsText);
  // A server without an audit forwarder takes the integration, but not the forwarding.
  const operation = initial ? 'replaceIntegration' : 'createIntegration';
  const variant = forward ? 'forward_audit' : undefined;
  const refused = useNotConfigured(operation, variant);
  const ok = name.trim() !== '' && bad.length === 0 && !refused;

  const submit = () => {
    if (!ok || busy) return;
    const out: Record<string, string | null> = {};
    for (const s of secrets) {
      if (s.remove) out[s.name] = null;
      else if (s.value !== '') out[s.name] = s.value;
    }
    if (newName.trim() && newValue !== '') out[newName.trim()] = newValue;
    onSubmit({
      name: name.trim(),
      kind,
      endpoint: endpoint.trim() || null,
      enabled,
      forward_audit: forward,
      settings,
      secrets: out,
    });
  };

  return (
    <form
      className={styles.form}
      onSubmit={(e) => {
        e.preventDefault();
        submit();
      }}
      autoComplete="off"
    >
      <div className={styles.formGrid}>
        <Field label="Name" hint="1 to 100 characters.">
          <TextInput
            value={name}
            onChange={(e) => setName(e.target.value)}
            maxLength={100}
            required
          />
        </Field>
        <Field label="Kind">
          <Select
            value={kind}
            onChange={setKind}
            options={INTEGRATION_KINDS.map((k) => ({ value: k, label: INTEGRATION_KIND_LABEL[k] }))}
          />
        </Field>
      </div>
      <Field
        label="Endpoint"
        hint="https://host[:port][/path], or tls://host:port for syslog to a SIEM. No credentials in the URL: put them in a secret."
      >
        <TextInput value={endpoint} onChange={(e) => setEndpoint(e.target.value)} mono />
      </Field>
      <div className={styles.row}>
        <Checkbox
          label="Enabled"
          checked={enabled}
          onChange={(e) => setEnabled(e.target.checked)}
        />
        <Checkbox
          label="Forward the audit log here"
          checked={forward}
          onChange={(e) => setForward(e.target.checked)}
        />
      </div>
      <Field
        label="Settings"
        hint="One key=value per line; names in lower case. Secrets do not go here."
        error={bad.length ? `Not key=value: ${bad.join(', ')}` : undefined}
      >
        <Textarea value={settingsText} onChange={(e) => setSettingsText(e.target.value)} rows={3} />
      </Field>
      <fieldset className={styles.form}>
        <legend>Secrets (write-only)</legend>
        {secrets.length === 0 && <p className={styles.muted}>No secret is set.</p>}
        {secrets.map((s, i) => {
          const state = initial?.secrets[s.name];
          return (
            <div key={s.name} className={styles.formGrid}>
              <Field
                label={`New value for ${s.name}`}
                hint={
                  state
                    ? `Set ${formatTimestamp(state.updated_at)} by ${state.updated_by}. Leave empty to keep it.`
                    : 'Leave empty to keep it.'
                }
              >
                <TextInput
                  type="password"
                  autoComplete="new-password"
                  value={s.value}
                  disabled={s.remove}
                  onChange={(e) =>
                    setSecrets((cur) =>
                      cur.map((x, j) => (j === i ? { ...x, value: e.target.value } : x)),
                    )
                  }
                />
              </Field>
              <Checkbox
                label={`Remove ${s.name}`}
                checked={s.remove}
                onChange={(e) =>
                  setSecrets((cur) =>
                    cur.map((x, j) =>
                      j === i ? { ...x, remove: e.target.checked, value: '' } : x,
                    ),
                  )
                }
              />
            </div>
          );
        })}
        <div className={styles.formGrid}>
          <Field label="Add a secret: name">
            <TextInput value={newName} onChange={(e) => setNewName(e.target.value)} mono />
          </Field>
          <Field label="Add a secret: value">
            <TextInput
              type="password"
              autoComplete="new-password"
              value={newValue}
              onChange={(e) => setNewValue(e.target.value)}
            />
          </Field>
        </div>
      </fieldset>
      <NotConfiguredNotice
        operation={operation}
        {...(variant ? { variant } : {})}
        consequence="Nothing was saved. Untick the forwarding to save the rest."
      />
      <div className={styles.row}>
        <Button type="submit" variant="primary" disabled={!ok} loading={busy}>
          {submitLabel}
        </Button>
        {onCancel && (
          <Button variant="ghost" onClick={onCancel}>
            Cancel
          </Button>
        )}
      </div>
    </form>
  );
}
