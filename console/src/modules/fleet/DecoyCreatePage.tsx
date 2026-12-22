import { useContext, useMemo, useState } from 'react';
import { Link, useLocation } from 'react-router';
import type {
  ApprovalView,
  Decoy,
  ExposureClass,
  PersonaFinding,
  Surface,
  DecoyView,
} from '@/api/schemas';
import { withGlobalParams } from '@/app/navigation';
import { ClockContext } from '@/app/time';
import { useOperationAccess } from '@/auth';
import {
  Badge,
  Button,
  Card,
  ChangeError,
  EmptyState,
  Field,
  KeyValues,
  Page,
  PageHeader,
  Select,
  Stepper,
  Textarea,
  TextInput,
  failureTitle,
} from '@/components';
import { formatInt } from '@/lib/format';
import {
  useCheckPersona,
  useCreateDecoy,
  useDecoyLookup,
  usePersonaLookup,
  useProfileVersionLookup,
  useSensorLookup,
} from './data';
import { FidelityGate } from './FidelityGate';
import { freeAddresses, personaLabel, sensorGroups, unusedPersonas } from './placement';
import { ChannelBadge, FleetNav, newTypedId, parseList, styles } from './ui';
import { EXPOSURE_CLASSES, EXPOSURE_CLASS_LABEL, isInternetFacing } from './vocab';
import { paths } from '@/app/paths';
import { ApprovalStatus, useFileApproval } from '@/components/approval';

const STEPS = ['Profile', 'Persona', 'Placement', 'Review'] as const;

const SURFACE_LINE =
  /^(tcp|udp)\/(\d{1,5})\s+([a-z0-9][a-z0-9_.-]{0,63})(?:\s+tls=([^/\s]+)\/(\S+))?$/i;

/** `tcp/443 https tls=<certificate>/<tls persona>` lines into surfaces; bad lines apart. */
export function parseSurfaces(text: string): { surfaces: Surface[]; bad: string[] } {
  const surfaces: Surface[] = [];
  const bad: string[] = [];
  for (const line of text.split('\n')) {
    const t = line.trim();
    if (!t) continue;
    const m = SURFACE_LINE.exec(t);
    const port = m ? Number(m[2]) : 0;
    if (!m || port < 1 || port > 65535) {
      bad.push(t);
      continue;
    }
    surfaces.push({
      transport: (m[1] ?? 'tcp').toLowerCase() as 'tcp' | 'udp',
      port,
      protocol: m[3] ?? '',
      ...(m[4] && m[5] ? { tls: { certificate: m[4], tls_persona: m[5] } } : {}),
    });
  }
  return { surfaces, bad };
}

/** Surfaces as editable lines. */
export function surfaceLines(surfaces: readonly Surface[]): string {
  return surfaces
    .map(
      (s) =>
        `${s.transport ?? 'tcp'}/${s.port} ${s.protocol}${s.tls ? ` tls=${s.tls.certificate}/${s.tls.tls_persona}` : ''}`,
    )
    .join('\n');
}

interface Draft {
  profile: string;
  surfaces: string;
  vulnPacks: string;
  persona: string;
  name: string;
  group: string;
  addresses: string;
  exposure: ExposureClass;
  reason: string;
}

const EMPTY: Draft = {
  profile: '',
  surfaces: '',
  vulnPacks: '',
  persona: '',
  name: '',
  group: '',
  addresses: '',
  exposure: 'lab',
  reason: '',
};

/**
 * W4, a new decoy: profile version, persona, placement, then a review that shows the fidelity
 * gate and the persona check before anything is filed. The API creates decoys as drafts and
 * never internet-facing: for an internet-facing exposure the decoy is created in the lab and a
 * two-person `decoy.exposure` request is filed with it.
 */
export function DecoyCreatePage() {
  const location = useLocation();
  const now = useContext(ClockContext);
  const access = useOperationAccess('createDecoy');
  const versions = useProfileVersionLookup();
  const personas = usePersonaLookup();
  const sensors = useSensorLookup();
  const decoys = useDecoyLookup();
  const create = useCreateDecoy();
  const check = useCheckPersona();
  const approval = useFileApproval(['approvals', 'fleet']);
  const [step, setStep] = useState(0);
  const [draft, setDraft] = useState<Draft>(EMPTY);
  const [findings, setFindings] = useState<PersonaFinding[] | null>(null);
  const [created, setCreated] = useState<DecoyView | null>(null);
  const [filed, setFiled] = useState<ApprovalView | null>(null);
  const set = <K extends keyof Draft>(k: K, v: Draft[K]) => setDraft((d) => ({ ...d, [k]: v }));
  const link = (to: string) => withGlobalParams(to, location.search);

  const allDecoys = useMemo(() => decoys.data?.items ?? [], [decoys.data]);
  const versionOptions = (versions.data?.items ?? []).filter((v) => v.spec.channel !== 'withdrawn');
  const chosenVersion = versionOptions.find((v) => v.id === draft.profile) ?? null;
  const personaOptions = unusedPersonas(personas.data?.items ?? [], allDecoys);
  const chosenPersona = personaOptions.find((p) => p.id === draft.persona) ?? null;
  const groups = sensorGroups(sensors.data?.items ?? []);
  const free = draft.group ? freeAddresses(sensors.data?.items ?? [], allDecoys, draft.group) : [];
  const surfaces = parseSurfaces(draft.surfaces);
  const addresses = parseList(draft.addresses);
  const internet = isInternetFacing(draft.exposure);
  const personaErrors = (findings ?? []).filter((f) => f.severity === 'error');

  const valid = [
    !!draft.profile && surfaces.surfaces.length > 0 && surfaces.bad.length === 0,
    !!draft.persona,
    !!draft.group && addresses.length > 0,
    !internet || draft.reason.trim().length > 0,
  ];

  const chooseProfile = (ref: string) => {
    // Propose the surfaces of a decoy already bound to this version (the bundle's ports).
    const sample = allDecoys.flatMap((d) => d.spec.profiles).find((p) => p.profile === ref);
    setDraft((d) => ({
      ...d,
      profile: ref,
      surfaces: d.surfaces || (sample ? surfaceLines(sample.surfaces) : ''),
    }));
  };

  const choosePersona = async (id: string) => {
    set('persona', id);
    setFindings(null);
    check.reset();
    if (!id) return;
    try {
      const res = await check.mutateAsync({ path: { id } });
      setFindings(res.body);
    } catch {
      // Shown from the mutation's error.
    }
  };

  const submit = async () => {
    if (!valid.every(Boolean) || !chosenVersion) return;
    const body: Decoy = {
      id: newTypedId('dcy', now()),
      name: draft.name.trim() || null,
      lifecycle: 'draft',
      persona: draft.persona,
      profiles: [
        {
          profile: chosenVersion.spec.profile,
          surfaces: surfaces.surfaces,
          vuln_packs: parseList(draft.vulnPacks),
        },
      ],
      sensor_group: draft.group,
      addresses,
      // The API never creates an internet-facing decoy: it starts in the lab.
      exposure: internet ? 'lab' : draft.exposure,
      labels: {},
    };
    try {
      const res = created ?? (await create.mutateAsync({ body })).body;
      setCreated(res);
      if (internet)
        setFiled(
          await approval.file('decoy.exposure', res.id, draft.reason.trim(), {
            exposure: draft.exposure,
          }),
        );
    } catch {
      // Shown from the mutations' errors.
    }
  };

  const header = (
    <PageHeader
      title="New decoy"
      description="A decoy starts as a draft: nothing answers until it is deployed."
      breadcrumbs={[
        { label: 'Fleet', to: link(paths.fleet) },
        { label: 'Decoys', to: link(paths.fleet) },
        { label: 'New decoy' },
      ]}
    />
  );

  if (!access.allowed)
    return (
      <Page>
        {header}
        <FleetNav />
        <EmptyState title="You cannot create decoys" description={access.reason} />
      </Page>
    );

  if (created && (!internet || filed))
    return (
      <Page>
        {header}
        <FleetNav />
        <Card title="Draft created">
          <div className={styles.stack} role="status" aria-label="Decoy created">
            <p style={{ margin: 0 }}>
              <Link to={link(paths.decoy(created.id))}>{created.spec.name ?? created.id}</Link> was
              created as a draft, {EXPOSURE_CLASS_LABEL[created.spec.exposure].toLowerCase()}.
              Deploy it from its page.
            </p>
            {filed && <ApprovalStatus approval={filed} />}
          </div>
        </Card>
      </Page>
    );

  return (
    <Page>
      {header}
      <FleetNav />
      <Stepper steps={STEPS} current={step} label="New decoy steps" />
      <Card title={`${step + 1}. ${STEPS[step] ?? ''}`}>
        <form
          className={styles.form}
          aria-label={STEPS[step]}
          onSubmit={(e) => {
            e.preventDefault();
            if (step < STEPS.length - 1) {
              if (valid[step]) setStep(step + 1);
            } else void submit();
          }}
        >
          {step === 0 && (
            <>
              <Field
                label="Profile version"
                hint={
                  versions.isPending
                    ? 'Loading versions…'
                    : 'Withdrawn versions are not offered; development versions stay in the lab.'
                }
              >
                <Select
                  value={draft.profile}
                  onChange={chooseProfile}
                  options={[
                    { value: '', label: 'Choose a version' },
                    ...versionOptions.map((v) => ({
                      value: v.id,
                      label: `${v.spec.profile} (${v.spec.channel})`,
                    })),
                  ]}
                />
              </Field>
              {chosenVersion && (
                <p className={styles.row} style={{ margin: 0 }}>
                  <ChannelBadge channel={chosenVersion.spec.channel} />
                  {chosenVersion.spec.notes && (
                    <span className={styles.small}>{chosenVersion.spec.notes}</span>
                  )}
                </p>
              )}
              <Field
                label="Surfaces"
                hint="One per line: tcp/443 https, or tcp/443 https tls=<certificate>/<TLS persona>."
                error={
                  surfaces.bad.length > 0
                    ? `Not a surface: ${surfaces.bad.slice(0, 3).join(', ')}`
                    : undefined
                }
              >
                <Textarea
                  value={draft.surfaces}
                  onChange={(e) => set('surfaces', e.target.value)}
                  rows={3}
                  className="mono"
                />
              </Field>
              <Field
                label="Vulnerability packs"
                hint="Comma-separated, as the profile bundle defines them (optional)."
              >
                <TextInput
                  value={draft.vulnPacks}
                  mono
                  onChange={(e) => set('vulnPacks', e.target.value)}
                />
              </Field>
            </>
          )}
          {step === 1 && (
            <>
              <Field
                label="Persona"
                hint={`${formatInt(personaOptions.length)} personas are not used by any decoy. A persona is never shared.`}
              >
                <Select
                  value={draft.persona}
                  onChange={(v) => void choosePersona(v)}
                  options={[
                    { value: '', label: 'Choose a persona' },
                    ...personaOptions.map((p) => ({ value: p.id, label: personaLabel(p) })),
                  ]}
                />
              </Field>
              <p className={styles.small} style={{ margin: 0 }}>
                <Link to={link(paths.personas)}>Personas</Link> are created and edited on their own
                page.
              </p>
              <PersonaCheck findings={findings} pending={check.isPending} error={check.error} />
            </>
          )}
          {step === 2 && (
            <>
              <Field label="Name" hint="Shown to analysts, never to attackers (optional).">
                <TextInput
                  value={draft.name}
                  onChange={(e) => set('name', e.target.value)}
                  maxLength={200}
                />
              </Field>
              <Field label="Sensor group">
                <Select
                  value={draft.group}
                  onChange={(v) => set('group', v)}
                  options={[
                    { value: '', label: 'Choose a group' },
                    ...groups.map((g) => ({ value: g, label: g })),
                  ]}
                />
              </Field>
              <Field
                label="Addresses"
                hint="One per line; addresses the group's sensors own and no decoy uses."
              >
                <Textarea
                  value={draft.addresses}
                  onChange={(e) => set('addresses', e.target.value)}
                  rows={3}
                  className="mono"
                />
              </Field>
              {draft.group && (
                <p className={styles.small} style={{ margin: 0 }}>
                  {free.length > 0 ? (
                    <>
                      Free in {draft.group}:{' '}
                      <span className="mono">{free.slice(0, 8).join(', ')}</span>
                      {free.length > 8 ? ` and ${formatInt(free.length - 8)} more` : ''}.{' '}
                      <Button
                        size="sm"
                        variant="ghost"
                        onClick={() => set('addresses', free[0] ?? '')}
                      >
                        Use the first free address
                      </Button>
                    </>
                  ) : (
                    `No free address in ${draft.group}.`
                  )}
                </p>
              )}
              <Field
                label="Exposure"
                hint="An internet-facing decoy is created in the lab; exposing it needs a second approver."
              >
                <Select<ExposureClass>
                  value={draft.exposure}
                  onChange={(v) => set('exposure', v)}
                  options={EXPOSURE_CLASSES.map((e) => ({
                    value: e,
                    label: EXPOSURE_CLASS_LABEL[e],
                  }))}
                />
              </Field>
            </>
          )}
          {step === 3 && (
            <>
              <KeyValues
                label="Summary"
                items={[
                  [
                    'Profile',
                    <span key="p" className="mono">
                      {chosenVersion?.spec.profile}
                    </span>,
                  ],
                  [
                    'Surfaces',
                    <span key="s" className="mono">
                      {surfaceLines(surfaces.surfaces).replace(/\n/g, ', ')}
                    </span>,
                  ],
                  ['Persona', chosenPersona ? personaLabel(chosenPersona) : draft.persona],
                  ['Sensor group', draft.group],
                  [
                    'Addresses',
                    <span key="a" className="mono">
                      {addresses.join(', ')}
                    </span>,
                  ],
                  [
                    'Exposure',
                    internet
                      ? `Lab now; ${EXPOSURE_CLASS_LABEL[draft.exposure].toLowerCase()} after approval`
                      : EXPOSURE_CLASS_LABEL[draft.exposure],
                  ],
                ]}
              />
              <h3 className={styles.small}>Fidelity gate</h3>
              {chosenVersion && <FidelityGate profile={chosenVersion.spec.profile} />}
              <h3 className={styles.small}>Persona check</h3>
              <PersonaCheck findings={findings} pending={check.isPending} error={check.error} />
              {personaErrors.length > 0 && (
                <p className={styles.notice} style={{ margin: 0 }}>
                  The persona has {formatInt(personaErrors.length)} consistency errors: an attacker
                  comparing its facts may notice. Fix the persona before deploying.
                </p>
              )}
              {internet && (
                <>
                  <p className={styles.notice} style={{ margin: 0 }}>
                    Internet exposure takes two people: the draft is created in the lab and a
                    request is filed. Nothing is exposed until another person approves it and it is
                    executed.
                  </p>
                  <Field label="Reason for the exposure request (recorded in the audit log)">
                    <Textarea
                      value={draft.reason}
                      onChange={(e) => set('reason', e.target.value)}
                      rows={2}
                      maxLength={1000}
                    />
                  </Field>
                </>
              )}
              <ChangeError error={create.error} label="Creation refused" />
              {created && internet && !filed && (
                <p className={styles.notice} style={{ margin: 0 }}>
                  The draft {created.id} was created;{' '}
                  {failureTitle(
                    approval.error,
                    'the exposure request was not filed.',
                    'whether the exposure request was filed is not known.',
                  )}
                </p>
              )}
              <ChangeError error={approval.error} label="Approval request refused" />
            </>
          )}
          <div className={styles.actions}>
            {step > 0 && (
              <Button variant="ghost" onClick={() => setStep(step - 1)} disabled={!!created}>
                Back
              </Button>
            )}
            {step < STEPS.length - 1 ? (
              <Button variant="primary" type="submit" disabled={!valid[step]}>
                Next
              </Button>
            ) : (
              <Button
                variant="primary"
                type="submit"
                disabled={!valid.every(Boolean)}
                loading={create.isPending || approval.isPending}
              >
                {created
                  ? 'Request approval'
                  : internet
                    ? 'Create draft and request exposure'
                    : 'Create draft'}
              </Button>
            )}
          </div>
        </form>
      </Card>
    </Page>
  );
}

function PersonaCheck({
  findings,
  pending,
  error,
}: {
  findings: PersonaFinding[] | null;
  pending: boolean;
  error: unknown;
}) {
  if (pending) return <p className={styles.muted}>Checking the persona…</p>;
  if (error) return <ChangeError error={error} label="Persona check failed" />;
  if (!findings) return null;
  if (findings.length === 0)
    return (
      <p className={styles.success} role="status">
        The persona is consistent.
      </p>
    );
  return (
    <ul className={styles.list} aria-label="Persona findings">
      {findings.map((f, i) => (
        <li key={`${f.code}-${i}`}>
          <Badge tone={f.severity === 'error' ? 'danger' : 'warning'}>{f.severity}</Badge>{' '}
          <span className="mono">{f.path}</span>: <span>{f.message}</span>
        </li>
      ))}
    </ul>
  );
}
