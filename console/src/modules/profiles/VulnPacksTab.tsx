import { PackageCheck } from 'lucide-react';
import { useMemo, useState } from 'react';
import { Link } from 'react-router';
import { etagOf, isApiError, type ListItem } from '@/api';
import type * as S from '@/api/schemas';
import { paths } from '@/app/paths';
import { useOperationAccess } from '@/auth';
import {
  Badge,
  Button,
  Checkbox,
  Dialog,
  EmptyState,
  ErrorState,
  Field,
  SkeletonText,
  TextInput,
  Textarea,
  describeError,
  useToast,
} from '@/components';
import { EntityLink } from '@/investigation';
import { formatInt } from '@/lib/format';
import { useBoundDecoys, useSetVulnPacks } from './data';
import styles from './profiles.module.css';

type DecoyView = ListItem<'listDecoys'>;

const REASON_MAX = 1000;
/** Pack identifiers as registry bundles name them (the API checks they exist). */
const PACK = /^[A-Za-z0-9._-]{1,128}$/;

interface Binding {
  decoy: DecoyView;
  index: number;
  binding: S.ProfileBinding;
}

function bindingsOf(decoys: readonly DecoyView[], refs: ReadonlySet<string>): Binding[] {
  return decoys.flatMap((decoy) =>
    decoy.spec.profiles.flatMap((binding, index) =>
      refs.has(binding.profile) ? [{ decoy, index, binding }] : [],
    ),
  );
}

/**
 * Packs another decoy enables for the same version: the API publishes no list of a bundle's
 * packs, so these are the candidates offered; any other identifier can be typed and the API
 * checks it against the registry bundle.
 */
function candidatesFor(all: readonly Binding[], ref: string): string[] {
  const out = new Set<string>();
  for (const b of all)
    if (b.binding.profile === ref) for (const p of b.binding.vuln_packs ?? []) out.add(p);
  return [...out].sort();
}

function PacksDialog({
  target,
  candidates,
  onClose,
  onStale,
}: {
  target: Binding;
  candidates: string[];
  onClose: () => void;
  onStale: () => void;
}) {
  const set = useSetVulnPacks();
  const access = useOperationAccess('setDecoyVulnPacks');
  const toast = useToast();
  const initial = target.binding.vuln_packs ?? [];
  const [enabled, setEnabled] = useState<string[]>(initial);
  const [extra, setExtra] = useState<string[]>([]);
  const [adding, setAdding] = useState('');
  const [reason, setReason] = useState('');
  const options = [...new Set([...candidates, ...initial, ...extra])].sort();
  const changed = enabled.length !== initial.length || enabled.some((p) => !initial.includes(p));
  const addValid = PACK.test(adding.trim());
  const etag = etagOf(target.decoy);
  const name = target.decoy.spec.name ?? target.decoy.id;
  const err = set.error;

  const toggle = (pack: string, on: boolean) =>
    setEnabled((cur) => (on ? [...new Set([...cur, pack])] : cur.filter((p) => p !== pack)));

  const submit = async () => {
    if (!etag || !changed || !access.allowed) return;
    try {
      const r = await set.mutateAsync({
        path: { id: target.decoy.id },
        ifMatch: etag,
        body: {
          profiles: [{ profile: target.binding.profile, vuln_packs: enabled }],
          reason: reason.trim() || null,
        },
      });
      const pub = r.body.publication;
      toast.show({
        title: `Vuln packs of ${name} changed`,
        description: r.body.publication_error
          ? `Recorded, but the publication failed: ${r.body.publication_error}`
          : pub
            ? `Published in desired-state generation ${pub.generation}.`
            : 'Recorded; the decoy is not in the desired state.',
        tone: r.body.publication_error ? 'warning' : 'success',
      });
      onClose();
    } catch (e) {
      if (isApiError(e) && e.isPreconditionFailed) onStale();
    }
  };

  return (
    <Dialog
      open
      onClose={onClose}
      title={`Change the vuln packs of ${name}?`}
      description={`Binding ${target.binding.profile}. Packs decide which flaws the decoy answers as vulnerable: the change is signed and published to its sensor group, and audited.`}
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button
            variant="primary"
            disabled={!access.allowed || !changed || !etag}
            title={
              !access.allowed
                ? access.reason
                : !changed
                  ? 'Nothing changed'
                  : !etag
                    ? 'The decoy carries no entity tag'
                    : undefined
            }
            loading={set.isPending}
            onClick={() => void submit()}
          >
            Apply packs
          </Button>
        </>
      }
    >
      <div className={styles.form}>
        {target.decoy.spec.lifecycle === 'burned' && (
          <p className={styles.warning}>
            This decoy is burned: attackers already know it. Adding packs to it changes nothing an
            attacker trusts.
          </p>
        )}
        <fieldset className={styles.packs}>
          <legend>Packs enabled</legend>
          {options.length === 0 && (
            <p className={styles.muted}>No pack known for this version yet: add one below.</p>
          )}
          {options.map((p) => (
            <Checkbox
              key={p}
              label={p}
              checked={enabled.includes(p)}
              onChange={(e) => toggle(p, e.target.checked)}
            />
          ))}
        </fieldset>
        <div className={styles.row}>
          <Field
            label="Add a pack"
            hint="As the registry bundle names it; the API checks it exists."
          >
            <TextInput
              size="sm"
              mono
              value={adding}
              onChange={(e) => setAdding(e.target.value)}
              maxLength={128}
            />
          </Field>
          <Button
            size="sm"
            disabled={!addValid}
            onClick={() => {
              const p = adding.trim();
              setExtra((cur) => [...new Set([...cur, p])]);
              toggle(p, true);
              setAdding('');
            }}
          >
            Add
          </Button>
        </div>
        <Field
          label="Reason (optional)"
          hint={`Audited, at most ${formatInt(REASON_MAX)} characters.`}
        >
          <Textarea
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            rows={2}
            maxLength={REASON_MAX}
          />
        </Field>
        {err && (
          <div className={styles.danger} role="alert">
            <p>
              {isApiError(err) && err.isPreconditionFailed
                ? 'The decoy changed since it was loaded. It was reloaded: check its packs and try again.'
                : isApiError(err) && err.isApprovalRequired
                  ? 'This change needs a second person: it waits for an approval.'
                  : isApiError(err) && err.code === 'policy_violation'
                    ? `Refused: ${err.detail ?? describeError(err)}`
                    : describeError(err)}
            </p>
            {isApiError(err) && err.isApprovalRequired && err.approvalId && (
              <p>
                <Link to={paths.approval(err.approvalId)}>
                  Open approval request {err.approvalId}
                </Link>
              </p>
            )}
            {isApiError(err) && err.fieldErrors.length > 0 && (
              <ul className={styles.list}>
                {err.fieldErrors.map((f) => (
                  <li key={`${f.field}:${f.message}`}>
                    <span className="mono">{f.field}</span>: {f.message}
                  </li>
                ))}
              </ul>
            )}
          </div>
        )}
      </div>
    </Dialog>
  );
}

/**
 * Vuln packs per decoy (W4): every decoy bound to a version of this profile, the packs each
 * binding enables, and a reviewed change through `setDecoyVulnPacks` with the decoy's tag.
 */
export function VulnPacksTab({
  profile,
  loading,
}: {
  profile: S.ProfileSummary | null;
  loading: boolean;
}) {
  const refs = useMemo(() => (profile?.versions ?? []).map((v) => v.profile), [profile]);
  const decoys = useBoundDecoys(refs);
  const access = useOperationAccess('setDecoyVulnPacks');
  const [target, setTarget] = useState<{ decoyId: string; index: number } | null>(null);

  if (loading || (refs.length > 0 && decoys.isPending))
    return (
      <div className={styles.panel}>
        <SkeletonText lines={5} />
      </div>
    );
  if (!profile)
    return (
      <EmptyState title="Profile not in the registry list" description="No version to show." />
    );
  if (decoys.isError)
    return <ErrorState error={decoys.error} onRetry={() => void decoys.refetch()} />;

  const all = bindingsOf(decoys.data?.items ?? [], new Set(refs));
  const current = target
    ? all.find((b) => b.decoy.id === target.decoyId && b.index === target.index)
    : undefined;

  return (
    <div className={styles.panel}>
      {all.length === 0 ? (
        <EmptyState
          title="No decoy runs this profile"
          description="Bind a version to a decoy in the fleet to enable vuln packs."
        />
      ) : (
        <table className={styles.table} aria-label="Decoys and their vuln packs">
          <thead>
            <tr>
              <th scope="col">Decoy</th>
              <th scope="col">Lifecycle</th>
              <th scope="col">Version</th>
              <th scope="col">Vuln packs</th>
              <th scope="col">
                <span className="visually-hidden">Actions</span>
              </th>
            </tr>
          </thead>
          <tbody>
            {all.map((b) => {
              const name = b.decoy.spec.name ?? b.decoy.id;
              const packs = b.binding.vuln_packs ?? [];
              return (
                <tr key={`${b.decoy.id}:${b.index}`}>
                  <th scope="row">
                    <EntityLink kind="decoy" id={b.decoy.id} label={name} />
                  </th>
                  <td>
                    <Badge tone={b.decoy.spec.lifecycle === 'burned' ? 'danger' : 'neutral'}>
                      {b.decoy.spec.lifecycle}
                    </Badge>
                  </td>
                  <td className="mono">{b.binding.profile}</td>
                  <td>
                    {packs.length === 0 ? (
                      <span className={styles.muted}>None</span>
                    ) : (
                      <span className={styles.row}>
                        {packs.map((p) => (
                          <Badge key={p} tone="accent">
                            {p}
                          </Badge>
                        ))}
                      </span>
                    )}
                  </td>
                  <td>
                    <Button
                      size="sm"
                      icon={<PackageCheck size={14} aria-hidden="true" />}
                      disabled={!access.allowed}
                      title={!access.allowed ? access.reason : undefined}
                      aria-label={`Change the vuln packs of ${name}`}
                      onClick={() => setTarget({ decoyId: b.decoy.id, index: b.index })}
                    >
                      Change
                    </Button>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      )}
      {(decoys.data?.next_cursor ?? null) !== null && (
        <p className={styles.muted}>
          Showing the first {formatInt(decoys.data?.items.length ?? 0)} decoys; the fleet page lists
          them all.
        </p>
      )}
      {current && (
        <PacksDialog
          key={`${current.decoy.id}:${current.index}`}
          target={current}
          candidates={candidatesFor(all, current.binding.profile)}
          onClose={() => setTarget(null)}
          onStale={() => void decoys.refetch()}
        />
      )}
    </div>
  );
}
