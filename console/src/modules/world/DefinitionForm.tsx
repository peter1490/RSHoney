import { Plus, Trash2 } from 'lucide-react';
import { useEffect, useState } from 'react';
import { Link } from 'react-router';
import { isApiError, type SuccessBody } from '@/api';
import type * as S from '@/api/schemas';
import { useOperationAccess } from '@/auth';
import {
  Button,
  Checkbox,
  Field,
  IconButton,
  TextInput,
  Textarea,
  describeError,
  useToast,
} from '@/components';
import { useSearchParamState, useSetSearchParams } from '@/lib/hooks/useSearchParamState';
import { useReplaceWorld } from './data';
import { fieldId, personaOfPath, worldPaths } from './paths';
import styles from './world.module.css';

type WorldDetail = SuccessBody<'getWorld'>;

type Messages = (path: string) => string | undefined;

function ListEditor({
  path,
  label,
  items,
  onChange,
  messagesFor,
  placeholder,
}: {
  path: 'domains' | 'external_domains' | 'public_ranges';
  label: string;
  items: string[];
  onChange: (items: string[]) => void;
  messagesFor: Messages;
  placeholder: string;
}) {
  return (
    <fieldset className={styles.fieldset}>
      <legend>{label}s</legend>
      {messagesFor(path) && (
        <p className={styles.danger} id={fieldId(path)} tabIndex={-1}>
          {messagesFor(path)}
        </p>
      )}
      {items.map((v, i) => (
        <div key={i} className={styles.listRow}>
          <Field label={`${label} ${i + 1}`} error={messagesFor(`${path}.${i}`)}>
            <TextInput
              id={fieldId(`${path}.${i}`)}
              mono
              value={v}
              placeholder={placeholder}
              onChange={(e) => onChange(items.map((x, k) => (k === i ? e.target.value : x)))}
            />
          </Field>
          <IconButton
            label={`Remove ${label.toLowerCase()} ${i + 1}`}
            icon={<Trash2 size={14} aria-hidden="true" />}
            size="sm"
            onClick={() => onChange(items.filter((_, k) => k !== i))}
          />
        </div>
      ))}
      <div className={styles.row}>
        <Button
          size="sm"
          icon={<Plus size={14} aria-hidden="true" />}
          onClick={() => onChange([...items, ''])}
        >
          Add {label.toLowerCase()}
        </Button>
      </div>
    </fieldset>
  );
}

function ProductsEditor({
  items,
  onChange,
  messagesFor,
}: {
  items: S.WorldProduct[];
  onChange: (items: S.WorldProduct[]) => void;
  messagesFor: Messages;
}) {
  const set = (i: number, patch: Partial<S.WorldProduct>) =>
    onChange(items.map((p, k) => (k === i ? { ...p, ...patch } : p)));
  return (
    <fieldset className={styles.fieldset}>
      <legend>Products</legend>
      {items.map((p, i) => (
        <div key={i} className={styles.productRow}>
          <Field label={`Product ${i + 1}`} error={messagesFor(`products.${i}.product`)}>
            <TextInput
              id={fieldId(`products.${i}.product`)}
              mono
              value={p.product}
              onChange={(e) => set(i, { product: e.target.value })}
            />
          </Field>
          <Field label={`Role of product ${i + 1}`} error={messagesFor(`products.${i}.role`)}>
            <TextInput
              id={fieldId(`products.${i}.role`)}
              value={p.role}
              onChange={(e) => set(i, { role: e.target.value })}
            />
          </Field>
          <Field label={`Hosts of product ${i + 1}`} error={messagesFor(`products.${i}.count`)}>
            <TextInput
              id={fieldId(`products.${i}.count`)}
              type="number"
              value={String(p.count)}
              onChange={(e) => set(i, { count: Number(e.target.value) })}
            />
          </Field>
          <Checkbox
            label="Exposed"
            checked={p.exposed ?? false}
            onChange={(e) => set(i, { exposed: e.target.checked })}
          />
          <IconButton
            label={`Remove product ${i + 1}`}
            icon={<Trash2 size={14} aria-hidden="true" />}
            size="sm"
            onClick={() => onChange(items.filter((_, k) => k !== i))}
          />
        </div>
      ))}
      <div className={styles.row}>
        <Button
          size="sm"
          icon={<Plus size={14} aria-hidden="true" />}
          onClick={() =>
            onChange([...items, { product: '', role: 'edge', count: 1, exposed: false }])
          }
        >
          Add product
        </Button>
      </div>
    </fieldset>
  );
}

/** Field paths this form renders an input for (others are listed in the refusal). */
function rendered(path: string, def: S.WorldDefinition): boolean {
  const simple = [
    'organisation_name',
    'slug',
    'sector',
    'country',
    'language',
    'people',
    'sites',
    'seed',
    'reference_time',
    'public_ca',
    'private_supernet',
    'notes',
    'domains',
    'external_domains',
    'public_ranges',
  ];
  if (simple.includes(path)) return true;
  const m = /^(domains|external_domains|public_ranges)\.(\d+)$/.exec(path);
  if (m) return Number(m[2]) < (def[m[1] as 'domains'] ?? []).length;
  const p = /^products\.(\d+)\.(product|role|count)$/.exec(path);
  return !!p && Number(p[1]) < (def.products ?? []).length;
}

/**
 * The definition of a world, edited in place and saved with the tag read (`If-Match`). Each
 * finding of the API (a refusal or the last check) is shown at the field it names; a link with
 * `?field=<path>` focuses that field.
 */
export function DefinitionForm({
  world,
  etag,
  onStale,
}: {
  world: WorldDetail;
  etag: string | null;
  onStale: () => void;
}) {
  const access = useOperationAccess('replaceWorld');
  const replace = useReplaceWorld();
  const toast = useToast();
  const setParams = useSetSearchParams();
  const [field] = useSearchParamState('field', '');
  const [draft, setDraft] = useState<S.WorldDefinition>(world.spec);
  const set = <K extends keyof S.WorldDefinition>(k: K, v: S.WorldDefinition[K]) =>
    setDraft((d) => ({ ...d, [k]: v }));
  const err = replace.error;
  const refusals = isApiError(err) ? err.fieldErrors : [];
  const check = world.status.last_check ?? null;

  const messagesFor: Messages = (path) => {
    const fromApi = refusals.filter((f) => f.field === path).map((f) => f.message);
    const fromCheck = (check?.findings ?? [])
      .filter((f) => f.path === path && f.severity !== 'info')
      .map((f) => `${f.rule}: ${f.message}`);
    const all = [...new Set([...fromApi, ...fromCheck])];
    return all.length > 0 ? all.join(' · ') : undefined;
  };

  useEffect(() => {
    if (!field) return;
    const el = document.getElementById(fieldId(field));
    if (!el) return;
    // A role that cannot change the world sees a disabled field: it is scrolled to, not focused.
    el.focus();
    if (typeof el.scrollIntoView === 'function') el.scrollIntoView({ block: 'center' });
  }, [field]);

  const save = async () => {
    if (!etag || !access.allowed) return;
    try {
      await replace.mutateAsync({ path: { id: world.id }, ifMatch: etag, body: draft });
      toast.show({ title: 'World saved', tone: 'success' });
    } catch {
      // Shown below.
    }
  };

  const unmatched = refusals.filter((f) => !rendered(f.field, draft));
  const text = (
    key: 'organisation_name' | 'sector' | 'country' | 'public_ca' | 'private_supernet',
    label: string,
    hint?: string,
  ) => (
    <Field label={label} hint={hint} error={messagesFor(key)}>
      <TextInput
        id={fieldId(key)}
        value={draft[key] ?? ''}
        onChange={(e) => set(key, e.target.value)}
      />
    </Field>
  );

  return (
    <form
      className={styles.form}
      onSubmit={(e) => {
        e.preventDefault();
        void save();
      }}
    >
      {err && (
        <div className={styles.danger} role="alert" aria-label="Save refused">
          <p>
            {isApiError(err) && err.isPreconditionFailed
              ? 'Someone changed this world since you loaded it. Your edits are kept here; reload to see theirs (your edits are then discarded).'
              : isApiError(err) && err.code === 'policy_violation'
                ? `The world rules refused the definition (${refusals.length} error-level findings). Each is shown at its field.`
                : describeError(err)}
          </p>
          {isApiError(err) && err.isPreconditionFailed && (
            <Button size="sm" onClick={onStale}>
              Reload (discard your edits)
            </Button>
          )}
          {unmatched.length > 0 && (
            <ul className={styles.list}>
              {unmatched.map((f) => {
                const persona = personaOfPath(f.field);
                return (
                  <li key={`${f.field}:${f.message}`}>
                    {persona ? (
                      <Link to={worldPaths.persona(persona)} className="mono">
                        {f.field}
                      </Link>
                    ) : (
                      <span className="mono">{f.field}</span>
                    )}
                    : {f.message}
                  </li>
                );
              })}
            </ul>
          )}
        </div>
      )}
      <fieldset disabled={!access.allowed} className={styles.form}>
        <div className={styles.grid2}>
          {text('organisation_name', 'Organisation name')}
          <Field
            label="Slug"
            hint="Personas refer to it: it cannot change."
            error={messagesFor('slug')}
          >
            <TextInput id={fieldId('slug')} mono value={draft.slug} readOnly />
          </Field>
          {text('sector', 'Sector pack')}
          {text('country', 'Country pack', 'Two lower-case letters.')}
          <Field
            label="Language"
            hint="Two lower-case letters; empty: the country's."
            error={messagesFor('language')}
          >
            <TextInput
              id={fieldId('language')}
              value={draft.language ?? ''}
              onChange={(e) => set('language', e.target.value || null)}
            />
          </Field>
          <Field
            label="Reference time"
            hint="The world's now (RFC 3339, UTC)."
            error={messagesFor('reference_time')}
          >
            <TextInput
              id={fieldId('reference_time')}
              mono
              value={draft.reference_time}
              onChange={(e) => set('reference_time', e.target.value)}
            />
          </Field>
          <Field label="People" error={messagesFor('people')}>
            <TextInput
              id={fieldId('people')}
              type="number"
              value={String(draft.people)}
              onChange={(e) => set('people', Number(e.target.value))}
            />
          </Field>
          <Field label="Sites" error={messagesFor('sites')}>
            <TextInput
              id={fieldId('sites')}
              type="number"
              value={String(draft.sites)}
              onChange={(e) => set('sites', Number(e.target.value))}
            />
          </Field>
          <Field label="Seed" error={messagesFor('seed')}>
            <TextInput
              id={fieldId('seed')}
              type="number"
              value={String(draft.seed)}
              onChange={(e) => set('seed', Number(e.target.value))}
            />
          </Field>
          {text('public_ca', 'Public certificate authority')}
          {text('private_supernet', 'Private supernet', 'Inside 10/8, 172.16/12 or 192.168/16.')}
        </div>
        <ListEditor
          path="domains"
          label="Public domain"
          items={draft.domains ?? []}
          onChange={(v) => set('domains', v)}
          messagesFor={messagesFor}
          placeholder="name.example"
        />
        <ListEditor
          path="external_domains"
          label="Partner domain"
          items={draft.external_domains ?? []}
          onChange={(v) => set('external_domains', v)}
          messagesFor={messagesFor}
          placeholder="supplier.example"
        />
        <ListEditor
          path="public_ranges"
          label="Public range"
          items={draft.public_ranges ?? []}
          onChange={(v) => set('public_ranges', v)}
          messagesFor={messagesFor}
          placeholder="198.51.100.0/24"
        />
        <ProductsEditor
          items={draft.products ?? []}
          onChange={(v) => set('products', v)}
          messagesFor={messagesFor}
        />
        <Field label="Notes" hint="Checked like every other text." error={messagesFor('notes')}>
          <Textarea
            id={fieldId('notes')}
            value={draft.notes ?? ''}
            onChange={(e) => set('notes', e.target.value || null)}
            rows={3}
          />
        </Field>
      </fieldset>
      <div className={styles.rowEnd}>
        {field && (
          <Button variant="ghost" onClick={() => setParams({ field: null }, true)}>
            Clear the highlighted field
          </Button>
        )}
        <Button
          variant="primary"
          disabled={!access.allowed || !etag}
          title={
            !access.allowed ? access.reason : !etag ? 'The world carries no entity tag' : undefined
          }
          loading={replace.isPending}
          onClick={() => void save()}
        >
          Save definition
        </Button>
      </div>
    </form>
  );
}
