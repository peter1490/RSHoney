import { Plus, Trash2 } from 'lucide-react';
import { useState } from 'react';
import { useNavigate } from 'react-router';
import { isApiError, useInvalidateModules } from '@/api';
import type * as S from '@/api/schemas';
import { useOperationAccess } from '@/auth';
import {
  Button,
  CopyButton,
  Dialog,
  ErrorState,
  Field,
  IconButton,
  Select,
  SkeletonText,
  TextInput,
  Textarea,
  describeError,
} from '@/components';
import { useCreateHoneytoken, useDecoyChoices, useTokenDescriptors } from './data';
import styles from './honeytokens.module.css';
import { honeytokenPaths } from './paths';
import { words } from './ui';

const MAX_PLACEMENTS = 100;

interface PlacementDraft {
  key: number;
  decoy: string;
  location: string;
}

/** Field errors of the API, by field name (`placements.location` covers every row). */
function errorOf(err: unknown, ...fields: string[]): string | undefined {
  if (!isApiError(err)) return undefined;
  return err.fieldErrors.find((f) => fields.includes(f.field))?.message;
}

const KNOWN_FIELDS = [
  'name',
  'description',
  'campaign',
  'tags',
  'descriptor',
  'expires_at',
  'placements',
  'placements.location',
];

function tagsOf(raw: string): string[] {
  return raw
    .split(',')
    .map((t) => t.trim())
    .filter((t) => t !== '');
}

/** The value, once: shown in this dialog only, copied by the user, gone when it closes. */
function MintedValue({ token }: { token: S.HoneytokenCreated }) {
  return (
    <div className={styles.form} role="status" aria-label="Honeytoken created">
      <p className={styles.success}>
        Honeytoken <span className="mono">{token.id}</span> created ({words(token.kind)}, minted
        from <span className="mono">{token.descriptor}</span>).
      </p>
      {token.username && (
        <>
          <span className={styles.muted}>User name</span>
          <code className={styles.value} aria-label="User name">
            {token.username}
          </code>
        </>
      )}
      <span className={styles.muted}>Token value (shown once)</span>
      <code className={styles.value} aria-label="Token value">
        {token.value}
      </code>
      <div className={styles.row}>
        <CopyButton value={token.value} label="Copy the value" iconOnly={false} />
      </div>
      <p className={styles.warning}>
        Plant the value where it belongs now. It is not shown again: a later reveal needs a reason
        and is audited.
      </p>
    </div>
  );
}

/**
 * Creates a honeytoken from a kind the minter publishes (`listTokenDescriptors`). The answer
 * carries the value once; it stays in this dialog's memory and is dropped when it closes.
 */
export function CreateTokenDialog({ onClose }: { onClose: () => void }) {
  const navigate = useNavigate();
  const access = useOperationAccess('createHoneytoken');
  const descriptors = useTokenDescriptors();
  const decoys = useDecoyChoices(true);
  const create = useCreateHoneytoken();
  const invalidate = useInvalidateModules();
  const [kind, setKind] = useState<S.HoneytokenKind | ''>('');
  const [descriptor, setDescriptor] = useState('');
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [campaign, setCampaign] = useState('');
  const [tags, setTags] = useState('');
  const [expires, setExpires] = useState('');
  const [placements, setPlacements] = useState<PlacementDraft[]>([
    { key: 0, decoy: '', location: '' },
  ]);
  const [nextKey, setNextKey] = useState(1);

  const list = descriptors.data ?? [];
  const kinds = [...new Set(list.map((d) => d.kind))];
  const chosenKind: S.HoneytokenKind | '' = kind || kinds[0] || '';
  const ofKind = list.filter((d) => d.kind === chosenKind);
  const chosenDescriptor =
    descriptor && ofKind.some((d) => d.id === descriptor)
      ? descriptor
      : (ofKind.find((d) => d.default)?.id ?? ofKind[0]?.id ?? '');
  const created = create.result?.body ?? null;
  const err = create.error;
  const general =
    err && !(isApiError(err) && err.fieldErrors.some((f) => KNOWN_FIELDS.includes(f.field)));
  const ready = access.allowed && name.trim() !== '';

  const submit = async () => {
    if (!ready || chosenKind === '') return;
    const planted = placements.filter((p) => p.location.trim() !== '' || p.decoy !== '');
    try {
      await create.reveal({
        body: {
          kind: chosenKind,
          descriptor: chosenDescriptor || null,
          name,
          description: description.trim() || null,
          campaign: campaign.trim() || null,
          tags: tagsOf(tags),
          expires_at: expires ? `${expires}T00:00:00Z` : null,
          placements: planted.map((p) => ({ decoy_id: p.decoy || null, location: p.location })),
        },
      });
      await invalidate(['honeytokens']);
    } catch {
      // Shown in the dialog.
    }
  };

  const close = () => {
    create.clear();
    onClose();
  };

  const decoyOptions = [
    { value: '', label: 'No decoy (another system)' },
    ...(decoys.data?.items ?? []).map((d) => ({ value: d.id, label: d.spec.name ?? d.id })),
  ];

  return (
    <Dialog
      open
      onClose={close}
      size="lg"
      title={created ? 'Honeytoken created' : 'Create a honeytoken'}
      description={
        created
          ? undefined
          : 'The minter makes the value; the API seals it. Placements record where it is planted.'
      }
      footer={
        created ? (
          <>
            <Button
              variant="ghost"
              onClick={() => {
                create.clear();
                navigate(honeytokenPaths.token(created.id));
              }}
            >
              Open the token
            </Button>
            <Button variant="primary" onClick={close}>
              Done
            </Button>
          </>
        ) : (
          <>
            <Button variant="ghost" onClick={close}>
              Cancel
            </Button>
            <Button
              variant="primary"
              disabled={!ready}
              title={!access.allowed ? access.reason : !name.trim() ? 'Give it a name' : undefined}
              loading={create.isPending}
              onClick={() => void submit()}
            >
              Create honeytoken
            </Button>
          </>
        )
      }
    >
      {created ? (
        <MintedValue token={created} />
      ) : descriptors.isPending ? (
        <SkeletonText lines={4} />
      ) : descriptors.isError ? (
        <ErrorState error={descriptors.error} compact onRetry={() => void descriptors.refetch()} />
      ) : (
        <form
          className={styles.form}
          onSubmit={(e) => {
            e.preventDefault();
            void submit();
          }}
        >
          <div className={styles.grid2}>
            <Field label="Kind" hint="Kinds the minter publishes.">
              <Select
                value={chosenKind}
                onChange={(v) => {
                  setKind(v as S.HoneytokenKind);
                  setDescriptor('');
                }}
                options={kinds.map((k) => ({ value: k, label: words(k) }))}
              />
            </Field>
            <Field label="Descriptor" error={errorOf(err, 'descriptor')}>
              <Select
                value={chosenDescriptor}
                onChange={(v) => setDescriptor(v)}
                options={ofKind.map((d) => ({
                  value: d.id,
                  label: `${d.id} (${words(d.class)}${d.default ? ', default' : ''})`,
                }))}
              />
            </Field>
          </div>
          <Field label="Name" error={errorOf(err, 'name')} hint="1 to 200 characters.">
            <TextInput value={name} onChange={(e) => setName(e.target.value)} maxLength={200} />
          </Field>
          <Field label="Description (optional)" error={errorOf(err, 'description')}>
            <Textarea
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              rows={2}
              maxLength={2000}
            />
          </Field>
          <div className={styles.grid2}>
            <Field label="Campaign (optional)" error={errorOf(err, 'campaign')}>
              <TextInput
                value={campaign}
                onChange={(e) => setCampaign(e.target.value)}
                maxLength={200}
              />
            </Field>
            <Field
              label="Tags (optional)"
              hint="Separated by commas; at most 32."
              error={errorOf(err, 'tags')}
            >
              <TextInput value={tags} onChange={(e) => setTags(e.target.value)} />
            </Field>
          </div>
          <Field
            label="Expires on (optional)"
            hint="No trip is expected after it (UTC)."
            error={errorOf(err, 'expires_at')}
          >
            <TextInput type="date" value={expires} onChange={(e) => setExpires(e.target.value)} />
          </Field>
          <fieldset className={styles.packs}>
            <legend>Placements</legend>
            {placements.map((p, i) => (
              <div key={p.key} className={styles.placementRow}>
                <Field label={`Decoy of placement ${i + 1}`}>
                  {decoys.isError ? (
                    <TextInput
                      mono
                      value={p.decoy}
                      placeholder="dcy_…"
                      onChange={(e) =>
                        setPlacements((cur) =>
                          cur.map((x) => (x.key === p.key ? { ...x, decoy: e.target.value } : x)),
                        )
                      }
                    />
                  ) : (
                    <Select
                      value={p.decoy}
                      onChange={(v) =>
                        setPlacements((cur) =>
                          cur.map((x) => (x.key === p.key ? { ...x, decoy: v } : x)),
                        )
                      }
                      options={decoyOptions}
                    />
                  )}
                </Field>
                <Field
                  label={`Location of placement ${i + 1}`}
                  error={i === 0 ? errorOf(err, 'placements.location', 'placements') : undefined}
                >
                  <TextInput
                    mono
                    value={p.location}
                    placeholder="/etc/app.conf, a share path, a page…"
                    maxLength={1024}
                    onChange={(e) =>
                      setPlacements((cur) =>
                        cur.map((x) => (x.key === p.key ? { ...x, location: e.target.value } : x)),
                      )
                    }
                  />
                </Field>
                <IconButton
                  label={`Remove placement ${i + 1}`}
                  icon={<Trash2 size={14} aria-hidden="true" />}
                  size="sm"
                  onClick={() => setPlacements((cur) => cur.filter((x) => x.key !== p.key))}
                />
              </div>
            ))}
            <div className={styles.row}>
              <Button
                size="sm"
                icon={<Plus size={14} aria-hidden="true" />}
                disabled={placements.length >= MAX_PLACEMENTS}
                onClick={() => {
                  setPlacements((cur) => [...cur, { key: nextKey, decoy: '', location: '' }]);
                  setNextKey((k) => k + 1);
                }}
              >
                Add placement
              </Button>
              <span className={styles.muted}>
                Placements are recorded at creation only (the API has no later addition).
              </span>
            </div>
          </fieldset>
          {general && (
            <p className={styles.danger} role="alert">
              {describeError(err)}
            </p>
          )}
        </form>
      )}
    </Dialog>
  );
}
