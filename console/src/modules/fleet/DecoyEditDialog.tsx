import { useState } from 'react';
import { isApiError } from '@/api';
import type {
  ApprovalKind,
  Decoy,
  EgressMode,
  ExposureClass,
  TwinQualificationPolicy,
  DecoyView,
  DecoyWritten,
} from '@/api/schemas';
import {
  Button,
  ChangeError,
  Checkbox,
  Dialog,
  Field,
  Select,
  Textarea,
  TextInput,
  useToast,
} from '@/components';
import { needsExposureApproval } from './addresses';
import { useInternalRanges, useReplaceDecoy, useSensorLookup, useTwinPoolLookup } from './data';
import { needsAttention, PublicationResult } from './PublicationResult';
import { sensorGroups } from './placement';
import { isStale, parseList, styles } from './ui';
import { EXPOSURE_CLASSES, EXPOSURE_CLASS_LABEL, isInternetFacing } from './vocab';
import { ApprovalRequest } from '@/components/approval';

/** Twin limits proposed when promotion is first enabled (the API checks them). */
const NEW_TWIN_POLICY: TwinQualificationPolicy = {
  enabled: true,
  max_concurrent: 1,
  max_session_seconds: 3600,
};

/** Stable JSON, null and undefined fields dropped: compares policies field by field. */
export function sameJson(a: unknown, b: unknown): boolean {
  const canon = (v: unknown): string =>
    JSON.stringify(v ?? null, (_k, x: unknown) => {
      if (x && typeof x === 'object' && !Array.isArray(x)) {
        const out: Record<string, unknown> = {};
        for (const k of Object.keys(x).sort()) {
          const y = (x as Record<string, unknown>)[k];
          if (y !== null && y !== undefined) out[k] = y;
        }
        return out;
      }
      return x;
    });
  return canon(a) === canon(b);
}

/** The fields a `decoy.exposure` request may carry, those that differ. */
function exposureChange(before: Decoy, after: Decoy): Record<string, unknown> {
  return {
    ...(after.exposure !== before.exposure ? { exposure: after.exposure } : {}),
    ...(sameJson(before.addresses, after.addresses) ? {} : { addresses: after.addresses }),
    ...(sameJson(before.profiles, after.profiles) ? {} : { profiles: after.profiles }),
    ...(after.sensor_group !== before.sensor_group ? { sensor_group: after.sensor_group } : {}),
  };
}

/**
 * The two-person requests a replacement needs (`replaceDecoy` answers 409 `approval_required`
 * for each): an Internet-facing decoy (by class or by address) made or widened, egress policy
 * changed, twin policy changed.
 */
export function approvalsNeeded(
  before: Decoy,
  after: Decoy,
  internal: readonly string[] = [],
): { kind: ApprovalKind; change: Record<string, unknown>; what: string }[] {
  const out: { kind: ApprovalKind; change: Record<string, unknown>; what: string }[] = [];
  if (needsExposureApproval(before, after, internal))
    out.push({
      kind: 'decoy.exposure',
      change: exposureChange(before, after),
      what:
        after.exposure !== before.exposure && isInternetFacing(after.exposure)
          ? `Exposure as ${EXPOSURE_CLASS_LABEL[after.exposure].toLowerCase()}`
          : 'Widening what faces the Internet (address, profile, surface, pack or sensor group)',
    });
  if (!sameJson(before.egress, after.egress))
    out.push({
      kind: 'decoy.egress_policy',
      change: { egress: after.egress ?? { mode: 'deny_all' } },
      what: 'The egress policy change',
    });
  if (!sameJson(before.twin_policy, after.twin_policy))
    out.push({
      kind: 'decoy.twin_policy',
      change: { twin_policy: after.twin_policy ?? { ...NEW_TWIN_POLICY, enabled: false } },
      what: 'The twin policy change',
    });
  return out;
}

/** `key=value` lines into labels; the lines that are not are returned apart. */
export function parseLabels(text: string): { labels: Record<string, string>; bad: string[] } {
  const labels: Record<string, string> = {};
  const bad: string[] = [];
  for (const line of text.split('\n')) {
    const t = line.trim();
    if (!t) continue;
    const eq = t.indexOf('=');
    if (eq <= 0) {
      bad.push(t);
      continue;
    }
    labels[t.slice(0, eq).trim()] = t.slice(eq + 1).trim();
  }
  return { labels, bad };
}

export interface DecoyEditDialogProps {
  decoy: DecoyView;
  etag: string;
  onClose: () => void;
  onReload: () => void;
}

/**
 * Edits a decoy (`replaceDecoy` with `If-Match`). The persona and the profile surfaces change by
 * rotation and by a new decoy; the lifecycle and the recorded approvals are not edited here
 * (the API refuses both). A change that needs a second approver is refused with 409: the
 * dialog then files the request instead.
 */
export function DecoyEditDialog({ decoy, etag, onClose, onReload }: DecoyEditDialogProps) {
  const replace = useReplaceDecoy();
  const ranges = useInternalRanges();
  const sensors = useSensorLookup();
  const [written, setWritten] = useState<DecoyWritten | null>(null);
  const pools = useTwinPoolLookup();
  const toast = useToast();
  const spec = decoy.spec;
  const [name, setName] = useState(spec.name ?? '');
  const [group, setGroup] = useState(spec.sensor_group);
  const [addresses, setAddresses] = useState(spec.addresses.join('\n'));
  const [exposure, setExposure] = useState<ExposureClass>(spec.exposure);
  const [egress, setEgress] = useState<EgressMode | ''>(spec.egress?.mode ?? '');
  const [twin, setTwin] = useState(spec.twin_policy?.enabled ?? false);
  const [pool, setPool] = useState(spec.twin_policy?.pool ?? '');
  const [labels, setLabels] = useState(
    Object.entries(spec.labels ?? {})
      .map(([k, v]) => `${k}=${v}`)
      .join('\n'),
  );
  const [packs, setPacks] = useState<string[]>(
    spec.profiles.map((p) => (p.vuln_packs ?? []).join(', ')),
  );
  const [needed, setNeeded] = useState<ReturnType<typeof approvalsNeeded>>([]);

  const groups = sensorGroups(sensors.data?.items ?? []);
  const parsedLabels = parseLabels(labels);

  const next = (): Decoy => ({
    ...spec,
    name: name.trim() || null,
    sensor_group: group,
    addresses: parseList(addresses),
    exposure,
    egress: egress ? { ...(spec.egress ?? {}), mode: egress } : (spec.egress ?? null),
    twin_policy:
      twin || spec.twin_policy
        ? { ...(spec.twin_policy ?? NEW_TWIN_POLICY), enabled: twin, pool: pool || null }
        : null,
    labels: parsedLabels.labels,
    profiles: spec.profiles.map((p, i) => ({ ...p, vuln_packs: parseList(packs[i] ?? '') })),
  });

  const submit = async () => {
    if (parsedLabels.bad.length > 0) return;
    const body = next();
    setNeeded([]);
    try {
      const res = await replace.mutateAsync({ path: { id: decoy.id }, body, ifMatch: etag });
      // Kept on screen when the nodes do not have (all of) the change.
      if (needsAttention(res.body)) return setWritten(res.body);
      toast.show({
        title: `${body.name ?? decoy.id} saved`,
        ...(res.body.publication
          ? { description: `Published as generation ${res.body.publication.generation}.` }
          : {}),
        tone: 'success',
      });
      onClose();
    } catch (e) {
      if (isApiError(e) && e.isApprovalRequired)
        setNeeded(approvalsNeeded(spec, body, ranges.data?.ranges ?? []));
    }
  };

  if (written)
    return (
      <Dialog
        key="written"
        open
        onClose={onClose}
        title={`${spec.name ?? decoy.id} saved`}
        footer={
          <Button variant="primary" onClick={onClose}>
            Close
          </Button>
        }
      >
        <PublicationResult
          result={written}
          recorded="Decoy saved"
          retry="Publish the desired state again from the Desired state page."
        />
      </Dialog>
    );

  return (
    <Dialog
      open
      onClose={onClose}
      title={`Edit ${spec.name ?? decoy.id}`}
      size="lg"
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            {needed.length > 0 ? 'Close' : 'Cancel'}
          </Button>
          <Button
            variant="primary"
            loading={replace.isPending}
            disabled={parsedLabels.bad.length > 0}
            onClick={() => void submit()}
          >
            Save
          </Button>
        </>
      }
    >
      <form
        className={styles.form}
        onSubmit={(e) => {
          e.preventDefault();
          void submit();
        }}
      >
        <div className={styles.formGrid}>
          <Field label="Name">
            <TextInput value={name} onChange={(e) => setName(e.target.value)} maxLength={200} />
          </Field>
          <Field label="Sensor group">
            <Select
              value={group}
              onChange={setGroup}
              options={(groups.includes(group) ? groups : [group, ...groups]).map((g) => ({
                value: g,
                label: g,
              }))}
            />
          </Field>
          <Field
            label="Exposure"
            hint="Widening to an internet-facing class needs a second approver."
          >
            <Select<ExposureClass>
              value={exposure}
              onChange={setExposure}
              options={EXPOSURE_CLASSES.map((e) => ({ value: e, label: EXPOSURE_CLASS_LABEL[e] }))}
            />
          </Field>
          <Field label="Egress" hint="Any change of the egress policy needs a second approver.">
            <Select<EgressMode | ''>
              value={egress}
              onChange={setEgress}
              options={[
                ...(spec.egress ? [] : [{ value: '' as const, label: 'Default (deny all)' }]),
                { value: 'deny_all', label: 'Deny all' },
                { value: 'fake_internet', label: 'Fake internet' },
              ]}
            />
          </Field>
        </div>
        <Field label="Addresses" hint="One per line; owned by the group's sensors.">
          <Textarea
            value={addresses}
            onChange={(e) => setAddresses(e.target.value)}
            rows={3}
            className="mono"
          />
        </Field>
        <div className={styles.formGrid}>
          <Checkbox
            label="Promote to a twin (needs a second approver)"
            checked={twin}
            onChange={(e) => setTwin(e.target.checked)}
          />
          <Field label="Twin pool">
            <Select
              value={pool}
              onChange={setPool}
              disabled={!twin}
              options={[
                { value: '', label: 'Default pool' },
                ...(pools.data?.items ?? []).map((p) => ({ value: p.id, label: p.spec.name })),
              ]}
            />
          </Field>
        </div>
        {spec.profiles.map((p, i) => (
          <Field
            key={p.profile}
            label={`Vulnerability packs of ${p.profile}`}
            hint="Comma-separated pack names, as the profile bundle defines them."
          >
            <TextInput
              value={packs[i] ?? ''}
              mono
              onChange={(e) => setPacks((all) => all.map((v, j) => (j === i ? e.target.value : v)))}
            />
          </Field>
        ))}
        <Field
          label="Labels"
          hint="One key=value per line."
          error={
            parsedLabels.bad.length > 0
              ? `Not key=value: ${parsedLabels.bad.slice(0, 3).join(', ')}`
              : undefined
          }
        >
          <Textarea value={labels} onChange={(e) => setLabels(e.target.value)} rows={3} />
        </Field>
        {needed.length > 0 ? (
          <div className={styles.stack} aria-label="Approvals needed">
            <p className={styles.notice} style={{ margin: 0 }}>
              Nothing was saved. Request the approvals below; save the other changes without them,
              or after the requests are executed.
            </p>
            {needed.map((n) => (
              <ApprovalRequest
                invalidates={['approvals', 'fleet']}
                key={n.kind}
                kind={n.kind}
                objectId={decoy.id}
                change={n.change}
                what={n.what}
              />
            ))}
          </div>
        ) : (
          <ChangeError error={replace.error} label="Change refused" />
        )}
        {isStale(replace.error) && (
          <div>
            <Button
              onClick={() => {
                onReload();
                onClose();
              }}
            >
              Reload the decoy and close
            </Button>
          </div>
        )}
      </form>
    </Dialog>
  );
}
