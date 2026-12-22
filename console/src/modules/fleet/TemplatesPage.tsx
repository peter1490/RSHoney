import { useMemo, useState } from 'react';
import { Link, useLocation, useNavigate, useParams } from 'react-router';
import type { AppliedCampaign, ApprovalKind, ApprovalView, CampaignTemplate } from '@/api/schemas';
import { withGlobalParams } from '@/app/navigation';
import { useOperationAccess } from '@/auth';
import {
  Button,
  Card,
  ChangeError,
  Checkbox,
  ConfirmDialog,
  ErrorState,
  Field,
  KeyValues,
  Page,
  PageHeader,
  Select,
  Skeleton,
  Textarea,
  TextInput,
  useToast,
} from '@/components';
import type { ColumnDef, SortState } from '@/investigation';
import { formatInt } from '@/lib/format';
import {
  useApplyCampaignTemplate,
  useCampaignTemplate,
  useCampaignTemplates,
  useDecoyLookup,
  useDeleteCampaignTemplate,
  usePersonaLookup,
  useProfileVersion,
} from './data';
import { surfaceLines } from './DecoyCreatePage';
import { FidelityGate } from './FidelityGate';
import { FleetListView, useFleetListState } from './FleetList';
import { PublicationResult } from './PublicationResult';
import { personaLabel, unusedPersonas } from './placement';
import { TemplateDialog } from './TemplateDialog';
import {
  ChannelBadge,
  ExposureBadge,
  FleetNav,
  LifecycleBadge,
  PermissionLine,
  parseList,
  styles,
} from './ui';
import { EXPOSURE_CLASS_LABEL, isInternetFacing } from './vocab';
import { paths } from '@/app/paths';
import { ApprovalStatus, useFileApproval } from '@/components/approval';

const DEFAULT_SORT: SortState = { id: 'name', desc: false };
/** Longest decoy name prefix the server takes (`MAX_PREFIX`). */
const MAX_PREFIX = 48;

const COLUMNS: ColumnDef<CampaignTemplate>[] = [
  { id: 'name', header: 'Template', value: (t) => t.name, width: 200, required: true },
  {
    id: 'profile',
    header: 'Profile',
    value: (t) => t.profile,
    cell: (t) => <span className="mono">{t.profile}</span>,
    width: 240,
  },
  {
    id: 'exposure',
    header: 'Exposure',
    value: (t) => t.exposure,
    cell: (t) => <ExposureBadge exposure={t.exposure} />,
    width: 190,
    sortable: false,
  },
  {
    id: 'decoys',
    header: 'Decoys',
    value: (t) => t.placements.reduce((n, p) => n + p.count, 0),
    width: 90,
    align: 'end',
    sortable: false,
  },
  {
    id: 'groups',
    header: 'Sensor groups',
    value: (t) => t.placements.map((p) => `${p.sensor_group} ×${p.count}`).join(', '),
    width: 260,
    sortable: false,
  },
  {
    id: 'duration_days',
    header: 'Days',
    value: (t) => t.duration_days ?? null,
    width: 80,
    align: 'end',
  },
  {
    id: 'description',
    header: 'Description',
    value: (t) => t.description ?? '',
    width: 320,
    sortable: false,
  },
];

/** Campaign templates (docs/05 §2.9): a set of decoys to place at once. */
export function TemplatesPage() {
  const navigate = useNavigate();
  const location = useLocation();
  const list = useFleetListState('listCampaignTemplates', COLUMNS, DEFAULT_SORT);
  const result = useCampaignTemplates(list.search);
  const create = useOperationAccess('createCampaignTemplate');
  const [creating, setCreating] = useState(false);
  return (
    <Page>
      <PageHeader
        title="Campaign templates"
        description="A profile version, its surfaces and a placement per sensor group: applying one creates the decoys at once."
        actions={
          <Button
            variant="primary"
            disabled={!create.allowed}
            title={create.allowed ? undefined : create.reason}
            onClick={() => setCreating(true)}
          >
            New template
          </Button>
        }
      />
      <FleetNav />
      <FleetListView
        label="Campaign templates"
        state={list}
        result={result}
        columns={COLUMNS}
        rowKey={(t) => t.name}
        defaultSort={DEFAULT_SORT}
        onRowActivate={(t) =>
          navigate(withGlobalParams(paths.campaignTemplate(t.name), location.search))
        }
        placeholder="e.g. exposure:external_unattributed sensor_group:eu-west"
        emptyTitle="No campaign template"
        exportName="campaign-templates"
        noun="templates"
      />
      {creating && (
        <TemplateDialog
          onClose={() => setCreating(false)}
          onSaved={(t) =>
            navigate(withGlobalParams(paths.campaignTemplate(t.name), location.search))
          }
        />
      )}
    </Page>
  );
}

/**
 * One template and its application (`applyCampaignTemplate`): the personas are picked among the
 * unused ones, the preview says what will be created, and an internet-facing template yields lab
 * drafts plus one two-person exposure request per decoy, filed from the result.
 */
export function TemplatePage() {
  const { id = '' } = useParams();
  const location = useLocation();
  const tpl = useCampaignTemplate(id);
  const link = (to: string) => withGlobalParams(to, location.search);
  const crumbs = [
    { label: 'Fleet', to: link(paths.fleet) },
    { label: 'Campaign templates', to: link(paths.campaignTemplates) },
  ];
  if (tpl.isPending)
    return (
      <Page>
        <PageHeader title="Campaign template" breadcrumbs={crumbs} />
        <Skeleton height={300} />
      </Page>
    );
  if (!tpl.data)
    return (
      <Page>
        <PageHeader title="Campaign template" breadcrumbs={[...crumbs, { label: id }]} />
        <ErrorState error={tpl.error} onRetry={() => void tpl.refetch()} />
      </Page>
    );
  return (
    <TemplateView
      key={tpl.data.etag}
      template={tpl.data.body}
      etag={tpl.data.etag ?? ''}
      crumbs={crumbs}
    />
  );
}

function TemplateView({
  template: t,
  etag,
  crumbs,
}: {
  template: CampaignTemplate;
  etag: string;
  crumbs: { label: string; to?: string }[];
}) {
  const location = useLocation();
  const navigate = useNavigate();
  const toast = useToast();
  const replaceAccess = useOperationAccess('replaceCampaignTemplate');
  const deleteAccess = useOperationAccess('deleteCampaignTemplate');
  const remove = useDeleteCampaignTemplate();
  const [open, setOpen] = useState<'edit' | 'delete' | null>(null);
  const link = (to: string) => withGlobalParams(to, location.search);
  const access = useOperationAccess('applyCampaignTemplate');
  const apply = useApplyCampaignTemplate();
  const personas = usePersonaLookup();
  const decoys = useDecoyLookup();
  const version = useProfileVersion(t.profile);
  const channel = version.data?.body.spec.channel;
  const total = t.placements.reduce((n, p) => n + p.count, 0);
  const internet = isInternetFacing(t.exposure);
  const unused = useMemo(
    () => unusedPersonas(personas.data?.items ?? [], decoys.data?.items ?? []),
    [personas.data, decoys.data],
  );
  const [picked, setPicked] = useState<string[] | null>(null);
  const chosen = picked ?? unused.slice(0, total).map((p) => p.id);
  // As the server: the first 48 characters of the template name, numbered on three digits.
  const defaultPrefix = [...t.name].slice(0, MAX_PREFIX).join('');
  const [prefix, setPrefix] = useState(defaultPrefix);
  const nameOf = (n: number) => `${prefix.trim() || defaultPrefix}-${String(n).padStart(3, '0')}`;
  const [packs, setPacks] = useState((t.vuln_packs ?? []).join(', '));
  const [activate, setActivate] = useState(false);
  const [reason, setReason] = useState('');
  const [result, setResult] = useState<AppliedCampaign | null>(null);

  const activateBlocked = internet
    ? 'An internet-facing template creates lab drafts; exposure takes two people'
    : channel === 'development'
      ? 'A development version is not deployed by a campaign'
      : '';
  const distinct = new Set(chosen.filter(Boolean)).size === total && chosen.length === total;
  const ready = access.allowed && distinct && reason.trim().length > 0 && !!prefix.trim();

  const submit = async () => {
    if (!ready) return;
    try {
      const res = await apply.mutateAsync({
        path: { id: t.name },
        body: {
          personas: chosen,
          reason: reason.trim(),
          name_prefix: prefix.trim(),
          vuln_packs: parseList(packs),
          activate: activate && !activateBlocked,
        },
      });
      setResult(res.body);
    } catch {
      // Shown from the mutation's error.
    }
  };

  return (
    <Page>
      <PageHeader
        title={t.name}
        breadcrumbs={[...crumbs, { label: t.name }]}
        meta={<ExposureBadge exposure={t.exposure} />}
        description={t.description || undefined}
        actions={
          <div className={styles.row}>
            <Button
              disabled={!replaceAccess.allowed}
              title={replaceAccess.allowed ? undefined : replaceAccess.reason}
              onClick={() => setOpen('edit')}
            >
              Edit
            </Button>
            <Button
              variant="danger"
              disabled={!deleteAccess.allowed}
              title={deleteAccess.allowed ? undefined : deleteAccess.reason}
              onClick={() => {
                remove.reset();
                setOpen('delete');
              }}
            >
              Delete
            </Button>
          </div>
        }
      />
      <FleetNav />
      <div className={styles.grid2}>
        <Card title="Template">
          <KeyValues
            label="Template"
            items={[
              [
                'Profile',
                <span key="p" className={styles.row}>
                  <Link className="mono" to={link(paths.profileVersion(t.profile))}>
                    {t.profile}
                  </Link>
                  {channel && <ChannelBadge channel={channel} />}
                </span>,
              ],
              [
                'Surfaces',
                <span key="s" className="mono">
                  {surfaceLines(t.surfaces).replace(/\n/g, ', ')}
                </span>,
              ],
              ['Vulnerability packs', (t.vuln_packs ?? []).join(', ') || '—'],
              ['Exposure', EXPOSURE_CLASS_LABEL[t.exposure]],
              [
                'Placements',
                t.placements.map((p) => `${p.sensor_group}: ${formatInt(p.count)}`).join(', '),
              ],
              ['Addresses per decoy', formatInt(t.addresses_per_decoy ?? 1)],
              ['Length', t.duration_days ? `${formatInt(t.duration_days)} days` : '—'],
            ]}
          />
        </Card>
        <Card title="Fidelity gate">
          <FidelityGate profile={t.profile} />
        </Card>
      </div>
      {result ? (
        <CampaignResult result={result} reason={reason.trim()} />
      ) : (
        <Card title="Apply">
          <form
            className={styles.form}
            aria-label="Apply the template"
            onSubmit={(e) => {
              e.preventDefault();
              void submit();
            }}
          >
            <PermissionLine decision={access} />
            <div className={styles.formGrid}>
              <Field label="Decoy name prefix">
                <TextInput
                  value={prefix}
                  onChange={(e) => setPrefix(e.target.value)}
                  maxLength={MAX_PREFIX}
                />
              </Field>
              <Field label="Vulnerability packs" hint="Comma-separated; the template's by default.">
                <TextInput value={packs} mono onChange={(e) => setPacks(e.target.value)} />
              </Field>
            </div>
            <fieldset className={styles.stack}>
              <legend>Personas, one per decoy (never shared)</legend>
              {unused.length < total && !personas.isPending && (
                <p className={styles.errors} role="alert">
                  {formatInt(unused.length)} unused personas for {formatInt(total)} decoys: create
                  personas first.
                </p>
              )}
              {Array.from({ length: total }, (_, i) => (
                <Field key={i} label={`Persona of decoy ${i + 1}`}>
                  <Select
                    value={chosen[i] ?? ''}
                    onChange={(v) => setPicked(chosen.map((c, j) => (j === i ? v : c)).concat())}
                    options={[
                      { value: '', label: 'Choose a persona' },
                      ...unused.map((p) => ({ value: p.id, label: personaLabel(p) })),
                    ]}
                  />
                </Field>
              ))}
              {!distinct && chosen.length === total && (
                <p className={styles.small} style={{ margin: 0 }}>
                  Every decoy needs its own persona.
                </p>
              )}
            </fieldset>
            <Checkbox
              label="Deploy at once"
              checked={activate && !activateBlocked}
              disabled={!!activateBlocked}
              title={activateBlocked || undefined}
              onChange={(e) => setActivate(e.target.checked)}
            />
            {activateBlocked && (
              <p className={styles.small} style={{ margin: 0 }}>
                {activateBlocked}.
              </p>
            )}
            <p className={styles.notice} role="status" aria-label="Preview">
              Creates {formatInt(total)} {total === 1 ? 'decoy' : 'decoys'} named {nameOf(1)}
              {total > 1 ? ` to ${nameOf(total)}` : ''} running {t.profile}
              {internet
                ? `, as lab drafts. Each then needs a two-person request to become ${EXPOSURE_CLASS_LABEL[t.exposure].toLowerCase()}.`
                : activate && !activateBlocked
                  ? `, deployed at once (${EXPOSURE_CLASS_LABEL[t.exposure].toLowerCase()}) and published.`
                  : `, as drafts (${EXPOSURE_CLASS_LABEL[t.exposure].toLowerCase()}).`}
            </p>
            <Field label="Reason (recorded in the audit log)" hint="1 to 1000 characters">
              <Textarea
                value={reason}
                onChange={(e) => setReason(e.target.value)}
                rows={2}
                maxLength={1000}
              />
            </Field>
            <ChangeError error={apply.error} label="Campaign refused" />
            <div className={styles.actions}>
              <Button
                type="submit"
                variant="primary"
                disabled={!ready}
                title={access.allowed ? undefined : access.reason}
                loading={apply.isPending}
              >
                Apply the template
              </Button>
            </div>
          </form>
        </Card>
      )}
      {open === 'edit' && (
        <TemplateDialog
          current={t}
          etag={etag}
          onClose={() => setOpen(null)}
          onSaved={() => setOpen(null)}
        />
      )}
      {open === 'delete' && (
        <ConfirmDialog
          title={`Delete ${t.name}`}
          description="The template is deleted. Decoys already created from it do not change."
          confirmLabel="Delete"
          onClose={() => setOpen(null)}
          error={remove.error}
          onConfirm={async () => {
            await remove.mutateAsync({ path: { id: t.name }, ifMatch: etag });
            toast.show({ title: `${t.name} deleted`, tone: 'success' });
            navigate(link(paths.campaignTemplates));
          }}
        />
      )}
    </Page>
  );
}

/** The campaign created, and the exposure requests it still needs. */
function CampaignResult({ result, reason }: { result: AppliedCampaign; reason: string }) {
  const location = useLocation();
  const approval = useFileApproval(['approvals', 'fleet']);
  const [filed, setFiled] = useState<ApprovalView[]>([]);
  const fileAll = async () => {
    try {
      const out: ApprovalView[] = [];
      for (const h of result.approvals_needed.slice(filed.length)) {
        const change =
          typeof h.change === 'object' && h.change !== null && !Array.isArray(h.change)
            ? (h.change as Record<string, unknown>)
            : null;
        out.push(await approval.file(h.kind as ApprovalKind, h.decoy, reason, change));
        setFiled((f) => [...f, ...out.slice(-1)]);
      }
    } catch {
      // Shown from the mutation's error; the requests filed so far stay listed.
    }
  };
  const remaining = result.approvals_needed.length - filed.length;
  return (
    <Card title="Campaign created">
      <div className={styles.stack} role="status" aria-label="Campaign result">
        <p style={{ margin: 0 }}>
          Campaign <span className="mono">{result.campaign}</span>:{' '}
          {formatInt(result.decoys.length)} decoys ({result.profile_channel} version).
        </p>
        {(result.publication || result.publication_error) && (
          <PublicationResult
            result={result}
            recorded="Decoys recorded"
            retry="Publish the desired state again from the Desired state page."
          />
        )}
        <ul className={styles.list} aria-label="Decoys created">
          {result.decoys.map((d) => (
            <li key={d.id}>
              <Link to={withGlobalParams(paths.decoy(d.id), location.search)}>
                {d.spec.name ?? d.id}
              </Link>{' '}
              <LifecycleBadge state={d.spec.lifecycle} /> {d.spec.sensor_group},{' '}
              <span className="mono">{d.spec.addresses.join(', ')}</span>
            </li>
          ))}
        </ul>
        {result.approvals_needed.length > 0 && (
          <>
            <p className={styles.notice} style={{ margin: 0 }}>
              {formatInt(result.approvals_needed.length)} exposure requests are needed before the
              decoys face the internet.
            </p>
            {remaining > 0 && (
              <div>
                <Button
                  variant="primary"
                  loading={approval.isPending}
                  onClick={() => void fileAll()}
                >
                  File {formatInt(remaining)} approval requests
                </Button>
              </div>
            )}
            <ChangeError error={approval.error} label="Approval request refused" />
            {filed.map((a) => (
              <ApprovalStatus key={a.id} approval={a} />
            ))}
          </>
        )}
      </div>
    </Card>
  );
}
