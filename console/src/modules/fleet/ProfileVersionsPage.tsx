import { useState } from 'react';
import { Link, useLocation, useNavigate, useParams } from 'react-router';
import type { ProfileVersion, ReleaseChannel, ProfileVersionView } from '@/api/schemas';
import { withGlobalParams } from '@/app/navigation';
import { useOperationAccess } from '@/auth';
import {
  Button,
  Card,
  ChangeError,
  ConfirmDialog,
  Dialog,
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
import { isOneOf } from '@/domain/vocab';
import type { ColumnDef, SortState } from '@/investigation';
import { formatTimestamp } from '@/lib/format';
import { quoteValue } from '@/lib/query';
import { useSearchParamState } from '@/lib/hooks/useSearchParamState';
import {
  useDecoyLookup,
  useDeleteProfileVersion,
  useProfileVersion,
  useProfileVersions,
  useRegisterProfileVersion,
  useReplaceProfileVersion,
} from './data';
import { BundleUploadCard, RunningNodesCard } from './BundleCards';
import { FidelityGate } from './FidelityGate';
import { FleetListView, useFleetListState } from './FleetList';
import { ChannelBadge, FleetNav, LifecycleBadge, styles } from './ui';
import { CHANNEL_LABEL, RELEASE_CHANNELS, isDeployedState } from './vocab';
import { paths } from '@/app/paths';

const DEFAULT_SORT: SortState = { id: 'profile', desc: false };
const SHA256 = /^[0-9a-f]{64}$/;
const PROFILE_REF = /^[a-z0-9][a-z0-9._-]{0,63}@[A-Za-z0-9][A-Za-z0-9.+_-]{0,63}$/;

const COLUMNS: ColumnDef<ProfileVersionView>[] = [
  {
    id: 'profile',
    header: 'Profile version',
    value: (v) => v.spec.profile,
    cell: (v) => <span className="mono">{v.spec.profile}</span>,
    width: 260,
    required: true,
  },
  {
    id: 'channel',
    header: 'Channel',
    value: (v) => RELEASE_CHANNELS.indexOf(v.spec.channel),
    exportValue: (v) => v.spec.channel,
    cell: (v) => <ChannelBadge channel={v.spec.channel} />,
    width: 120,
  },
  {
    id: 'signed_by',
    header: 'Signed by',
    value: (v) => v.spec.signed_by ?? '',
    width: 180,
    sortable: false,
  },
  {
    id: 'bundle',
    header: 'Bundle SHA-256',
    value: (v) => v.spec.bundle_sha256,
    cell: (v) => <span className="mono">{v.spec.bundle_sha256.slice(0, 16)}…</span>,
    width: 170,
    sortable: false,
  },
  { id: 'notes', header: 'Notes', value: (v) => v.spec.notes ?? '', width: 300, sortable: false },
];

/**
 * Profile versions registered for deployment (`name@version`, bundle digest, release channel).
 * Promotion through the fidelity gate is the profiles module's; here a version is registered,
 * annotated, moved between channels or withdrawn.
 */
export function ProfileVersionsPage() {
  const navigate = useNavigate();
  const location = useLocation();
  const access = useOperationAccess('registerProfileVersion');
  const [creating, setCreating] = useState(false);
  const [channelParam, setChannel] = useSearchParamState('channel', '');
  const channel = isOneOf(RELEASE_CHANNELS, channelParam) ? channelParam : '';
  const list = useFleetListState('listProfileVersions', COLUMNS, DEFAULT_SORT, [
    channel ? `channel:${channel}` : '',
  ]);
  const result = useProfileVersions(list.search);
  return (
    <Page>
      <PageHeader
        title="Profile versions"
        description="Protocol profile bundles registered for deployment, with their release channel."
        actions={
          <Button
            variant="primary"
            disabled={!access.allowed}
            title={access.allowed ? undefined : access.reason}
            onClick={() => setCreating(true)}
          >
            Register a version
          </Button>
        }
      />
      <FleetNav />
      <FleetListView
        label="Profile versions"
        state={list}
        result={result}
        columns={COLUMNS}
        rowKey={(v) => v.id}
        defaultSort={DEFAULT_SORT}
        onRowActivate={(v) =>
          navigate(withGlobalParams(paths.profileVersion(v.id), location.search))
        }
        rowTone={(v) => (v.spec.channel === 'withdrawn' ? 'danger' : null)}
        placeholder="e.g. channel:fleet profile:openssh*"
        filters={
          <Field label="Channel">
            <Select
              value={channel}
              onChange={setChannel}
              options={[
                { value: '', label: 'Any' },
                ...RELEASE_CHANNELS.map((c) => ({ value: c, label: CHANNEL_LABEL[c] })),
              ]}
            />
          </Field>
        }
        emptyTitle="No profile version"
        exportName="profile-versions"
        noun="versions"
      />
      {creating && (
        <ProfileVersionDialog
          onClose={() => setCreating(false)}
          onSaved={(v) => navigate(withGlobalParams(paths.profileVersion(v.id), location.search))}
        />
      )}
    </Page>
  );
}

/**
 * Channels this page may set: `development` on registration; on a change, the current channel
 * or `withdrawn` (`replaceProfileVersion` refuses anything else).
 */
export function channelOptions(current: ReleaseChannel | null): ReleaseChannel[] {
  if (current === null) return ['development'];
  return current === 'withdrawn' ? ['withdrawn'] : [current, 'withdrawn'];
}

function ProfileVersionDialog({
  current,
  etag,
  onClose,
  onSaved,
}: {
  current?: ProfileVersionView;
  etag?: string;
  onClose: () => void;
  onSaved?: (v: ProfileVersionView) => void;
}) {
  const register = useRegisterProfileVersion();
  const replace = useReplaceProfileVersion();
  const toast = useToast();
  const spec = current?.spec;
  const [profile, setProfile] = useState(spec?.profile ?? '');
  const [sha, setSha] = useState(spec?.bundle_sha256 ?? '');
  const [channel, setChannel] = useState<ReleaseChannel>(spec?.channel ?? 'development');
  const [signedBy, setSignedBy] = useState(spec?.signed_by ?? '');
  const [notes, setNotes] = useState(spec?.notes ?? '');
  const m = current ? replace : register;
  const ready = PROFILE_REF.test(profile) && SHA256.test(sha);
  const submit = async () => {
    if (!ready) return;
    const body: ProfileVersion = {
      profile,
      bundle_sha256: sha,
      channel,
      signed_by: signedBy.trim() || null,
      notes: notes.trim() || null,
    };
    try {
      const res =
        current && etag
          ? await replace.mutateAsync({ path: { id: current.id }, body, ifMatch: etag })
          : await register.mutateAsync({ body });
      toast.show({ title: `${profile} saved`, tone: 'success' });
      onClose();
      onSaved?.(res.body);
    } catch {
      // Shown from the mutation's error.
    }
  };
  return (
    <Dialog
      open
      onClose={onClose}
      title={current ? `Edit ${spec?.profile ?? current.id}` : 'Register a profile version'}
      size="md"
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button
            variant="primary"
            disabled={!ready}
            loading={m.isPending}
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
        <Field
          label="Profile version"
          hint="name@version"
          error={profile && !PROFILE_REF.test(profile) ? 'Expected name@version' : undefined}
        >
          <TextInput
            value={profile}
            mono
            readOnly={!!current}
            onChange={(e) => setProfile(e.target.value.trim())}
          />
        </Field>
        <Field
          label="Bundle SHA-256"
          hint={current ? 'A registered bundle never changes: register a new version.' : undefined}
          error={sha && !SHA256.test(sha) ? '64 lower-case hexadecimal characters' : undefined}
        >
          <TextInput
            value={sha}
            mono
            readOnly={!!current}
            onChange={(e) => setSha(e.target.value.trim())}
          />
        </Field>
        <Field
          label="Channel"
          hint={
            current
              ? 'Here a version is only withdrawn; promotion to canary and fleet goes through the fidelity gate (Profiles).'
              : 'A version is registered in development; promotion goes through the fidelity gate (Profiles).'
          }
        >
          <Select<ReleaseChannel>
            value={channel}
            onChange={setChannel}
            disabled={!spec || spec.channel === 'withdrawn'}
            options={channelOptions(spec?.channel ?? null).map((c) => ({
              value: c,
              label: CHANNEL_LABEL[c],
            }))}
          />
        </Field>
        <Field label="Signing key">
          <TextInput value={signedBy} onChange={(e) => setSignedBy(e.target.value)} />
        </Field>
        <Field label="Notes">
          <Textarea value={notes} onChange={(e) => setNotes(e.target.value)} rows={3} />
        </Field>
        <ChangeError error={m.error} label="Change refused" />
      </form>
    </Dialog>
  );
}

/** One profile version: digest, channel, the fidelity gate, and the decoys running it. */
export function ProfileVersionPage() {
  const { id = '' } = useParams();
  const location = useLocation();
  const navigate = useNavigate();
  const toast = useToast();
  const resource = useProfileVersion(id);
  const decoys = useDecoyLookup(id ? `profile:${quoteValue(id)}` : '');
  const replaceAccess = useOperationAccess('replaceProfileVersion');
  const deleteAccess = useOperationAccess('deleteProfileVersion');
  const remove = useDeleteProfileVersion();
  const [open, setOpen] = useState<'edit' | 'delete' | null>(null);
  const link = (to: string) => withGlobalParams(to, location.search);
  const crumbs = [
    { label: 'Fleet', to: link(paths.fleet) },
    { label: 'Profile versions', to: link(paths.profileVersions) },
  ];
  const view = resource.data?.body ?? null;
  const etag = resource.data?.etag ?? view?.meta.etag ?? '';
  if (resource.isPending)
    return (
      <Page>
        <PageHeader title="Profile version" breadcrumbs={crumbs} />
        <Skeleton height={300} />
      </Page>
    );
  if (!view)
    return (
      <Page>
        <PageHeader title="Profile version" breadcrumbs={[...crumbs, { label: id }]} />
        <ErrorState error={resource.error} onRetry={() => void resource.refetch()} />
      </Page>
    );
  const v = view.spec;
  const users = (decoys.data?.items ?? []).filter((d) =>
    d.spec.profiles.some((b) => b.profile === v.profile),
  );
  const deployedUsers = users.filter((d) => isDeployedState(d.spec.lifecycle)).length;
  // None in a list that did not arrive, or arrived in part, is not "none".
  const deployed =
    deployedUsers > 0 || (decoys.data && !decoys.data.next_cursor) ? deployedUsers : null;
  return (
    <Page>
      <PageHeader
        title={v.profile}
        breadcrumbs={[...crumbs, { label: v.profile }]}
        meta={<ChannelBadge channel={v.channel} />}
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
        <Card title="Version">
          <KeyValues
            label="Version"
            items={[
              ['Channel', <ChannelBadge key="c" channel={v.channel} />],
              [
                'Bundle SHA-256',
                <span key="s" className="mono">
                  {v.bundle_sha256}
                </span>,
              ],
              ['Signing key', v.signed_by ?? '—'],
              ['Notes', v.notes ? <span key="n">{v.notes}</span> : '—'],
              ['Changed', `${formatTimestamp(view.meta.updated_at)} by ${view.meta.updated_by}`],
            ]}
          />
        </Card>
        <Card title="Fidelity gate">
          <FidelityGate profile={v.profile} />
        </Card>
        <BundleUploadCard key={v.profile} version={v} deployed={deployed} />
        <RunningNodesCard version={v} />
        <Card title="Decoys running it">
          {users.length === 0 ? (
            <p className={styles.muted}>No decoy runs this version.</p>
          ) : (
            <ul className={styles.list} aria-label="Decoys running the version">
              {users.map((d) => (
                <li key={d.id}>
                  <Link to={link(paths.decoy(d.id))}>{d.spec.name ?? d.id}</Link>{' '}
                  <LifecycleBadge state={d.spec.lifecycle} />
                </li>
              ))}
            </ul>
          )}
        </Card>
      </div>
      {open === 'edit' && (
        <ProfileVersionDialog
          current={view}
          etag={etag}
          onClose={() => {
            setOpen(null);
            void resource.refetch();
          }}
        />
      )}
      {open === 'delete' && (
        <ConfirmDialog
          title={`Delete ${v.profile}`}
          description="Refused while a decoy runs it; withdraw it instead to stop new decoys."
          confirmLabel="Delete"
          onConfirm={async () => {
            await remove.mutateAsync({ path: { id: view.id }, ifMatch: etag });
            toast.show({ title: `${v.profile} deleted`, tone: 'success' });
            navigate(link(paths.profileVersions));
          }}
          onClose={() => setOpen(null)}
          error={remove.error}
        />
      )}
    </Page>
  );
}
