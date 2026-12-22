import { Send } from 'lucide-react';
import { useState } from 'react';
import { useNotConfigured } from '@/api';
import type { ArtifactWithAnalysis, ShareDestination, Tlp } from '@/api/schemas';
import { usePermission } from '@/auth';
import {
  Badge,
  Button,
  Card,
  Checkbox,
  EmptyState,
  ErrorState,
  Field,
  KeyValues,
  NotConfigured,
  NotConfiguredNotice,
  ReasonDialog,
  Select,
  SkeletonText,
  TextInput,
  useOperation,
} from '@/components';
import { formatTimestamp } from '@/lib/format';
import { TLPS } from './catalog';
import { useShareArtifact, useShareDestinations } from './data';
import styles from './artifacts.module.css';

export const TLP_LABEL: Record<Tlp, string> = {
  clear: 'TLP:CLEAR',
  green: 'TLP:GREEN',
  amber: 'TLP:AMBER',
  amber_strict: 'TLP:AMBER+STRICT',
  red: 'TLP:RED',
};

const TLP_TONE = {
  clear: 'neutral',
  green: 'success',
  amber: 'warning',
  amber_strict: 'warning',
  red: 'danger',
} as const;

/** Why the sample cannot go with the bundle, or '' when it can. */
function sampleBlocker(
  artifact: ArtifactWithAnalysis,
  partner: ShareDestination | null,
  allowed: boolean,
  reason: string,
) {
  if (!allowed) return reason || 'Sending the sample also needs evidence.download';
  if (!artifact.sample_held) return 'The platform does not hold the bytes of this artifact';
  if (partner && partner.allows_samples !== true) return `${partner.name} accepts no samples`;
  return '';
}

/** Markings a partner may receive: up to its most restrictive one (`max_tlp`). */
export function markingsFor(partner: ShareDestination | null): readonly Tlp[] {
  if (!partner) return TLPS;
  const max = TLPS.indexOf(partner.max_tlp);
  return max < 0 ? TLPS : TLPS.slice(0, max + 1);
}

/**
 * Sharing with an established CTI partner (W6). Outward-facing: the confirmation names what
 * leaves the organisation, asks for the reason the API records and sends with the bundle, and the
 * marking. The partners come from the sharing configuration (`listShareDestinations`): the
 * dialog offers only those, the markings each accepts and the sample only to a partner that
 * takes samples. The API checks all of it again, and refuses when no CTI connector is
 * configured ("nothing was sent"); the panel says so beforehand.
 */
export function SharePanel({
  artifact,
  onStale,
}: {
  artifact: ArtifactWithAnalysis;
  onStale: () => void;
}) {
  const perm = usePermission('feeds.publish');
  const download = usePermission('evidence.download');
  const share = useShareArtifact();
  const destinations = useShareDestinations();
  const op = useOperation(onStale);
  const [open, setOpen] = useState(false);
  const [destination, setDestination] = useState('');
  const [tlpChoice, setTlp] = useState<Tlp>('amber');
  const [withSample, setWithSample] = useState(false);
  const [caseId, setCaseId] = useState('');
  const refused = useNotConfigured('shareArtifact');
  const partners = destinations.data?.destinations ?? [];
  // Without the list (an older API, or the read failed) the identifier is typed, as before;
  // the API checks it against the sharing configuration either way.
  const typed = destinations.isError;
  const partner = typed
    ? null
    : (partners.find((p) => p.id === destination) ?? partners[0] ?? null);
  const markings = markingsFor(partner);
  // The marking chosen, or the partner's most restrictive one when it accepts less.
  const tlp: Tlp = markings.includes(tlpChoice) ? tlpChoice : (markings.at(-1) ?? 'clear');
  const noSample = sampleBlocker(artifact, partner, download.allowed, download.reason);
  const fieldError = (f: string) => op.fieldErrors.find((e) => e.field === f)?.message;
  const dest = typed ? destination.trim() : (partner?.id ?? '');
  const connectorOff = destinations.data?.connector_configured === false;
  const blocker = !perm.allowed
    ? perm.reason || 'Needs feeds.publish'
    : connectorOff
      ? 'No CTI connector is configured on this server: nothing would be sent'
      : (refused?.detail ?? '');

  return (
    <Card
      title="Sharing"
      subtitle="To established CTI partners only"
      actions={
        <Button
          size="sm"
          icon={<Send size={14} aria-hidden="true" />}
          disabled={!!blocker}
          title={blocker || undefined}
          onClick={() => {
            op.reset();
            setDestination('');
            setTlp('amber');
            setWithSample(false);
            setCaseId('');
            setOpen(true);
          }}
        >
          Share with a CTI partner…
        </Button>
      }
    >
      {connectorOff && (
        <NotConfigured
          detail="No CTI connector is configured on this server"
          capability="cti_sharing"
          consequence="Nothing can be shared from here: the API refuses and nothing is sent."
        />
      )}
      <NotConfiguredNotice operation="shareArtifact" />
      {artifact.shares.length === 0 ? (
        <p className={styles.muted}>This artifact was not shared.</p>
      ) : (
        <ul className={styles.plainList} aria-label="Shares">
          {artifact.shares.map((s) => (
            <li key={s.id}>
              <span className="num">{formatTimestamp(s.shared_at)}</span> · {s.destination_name}{' '}
              <Badge tone={TLP_TONE[s.tlp]}>{TLP_LABEL[s.tlp]}</Badge>
              {s.include_sample ? ' · with the sample (encrypted)' : ' · metadata and indicators'} ·
              by {s.shared_by} · reference <span className={styles.mono}>{s.remote_reference}</span>
              <br />
              <span className={styles.muted}>{s.reason}</span>
            </li>
          ))}
        </ul>
      )}
      {open && (
        <ReasonDialog
          title="Share outside the organisation?"
          description={`This sends the artifact's hashes, analysis summary and ${artifact.analysis?.indicators?.length ?? 0} indicators to a partner outside the organisation. The API records the share in the audit log before anything is sent, and sends your reason with the bundle.`}
          confirm="Send to the partner"
          danger
          minReason={10}
          maxReason={1000}
          ready={
            (typed ? dest.length >= 1 && dest.length <= 64 : !!partner) && caseId.length <= 128
          }
          busy={op.busy}
          error={op.error}
          fieldErrors={op.fieldErrors}
          onClose={() => setOpen(false)}
          onConfirm={(reason) =>
            void op
              .run(
                () =>
                  share.run(artifact, {
                    destination: dest,
                    reason,
                    tlp,
                    include_sample: withSample && !noSample,
                    case_id: caseId.trim() || null,
                  }),
                {
                  title: 'Shared with the partner',
                  description: `Sent to ${partner?.name ?? dest}.`,
                },
              )
              .then((ok) => ok && setOpen(false))
          }
        >
          {destinations.isPending ? (
            <SkeletonText lines={3} lineHeight={16} />
          ) : typed ? (
            <>
              <ErrorState
                error={destinations.error}
                onRetry={() => void destinations.refetch()}
                compact
              />
              <Field
                label="Partner identifier"
                hint="The list of partners could not be read: type the identifier from the sharing configuration"
                error={fieldError('destination')}
              >
                <TextInput
                  mono
                  value={destination}
                  onChange={(e) => setDestination(e.target.value)}
                  maxLength={64}
                />
              </Field>
              <Field label="Marking" error={fieldError('tlp')}>
                <Select<Tlp>
                  value={tlp}
                  onChange={setTlp}
                  options={markings.map((t) => ({ value: t, label: TLP_LABEL[t] }))}
                />
              </Field>
            </>
          ) : partners.length === 0 ? (
            <EmptyState
              compact
              title="No established partner"
              description="The sharing configuration lists no CTI partner: there is nobody to share with."
            />
          ) : (
            <>
              <Field
                label="Partner"
                hint="Established partners from the sharing configuration"
                error={fieldError('destination')}
              >
                <Select
                  value={partner?.id ?? ''}
                  onChange={setDestination}
                  options={partners.map((p) => ({
                    value: p.id,
                    label: `${p.name} (${p.kind}, up to ${TLP_LABEL[p.max_tlp]})`,
                  }))}
                />
              </Field>
              {partner && (
                <KeyValues
                  label="Partner"
                  items={[
                    ['Identifier', <span className={styles.mono}>{partner.id}</span>],
                    ['Kind', partner.kind],
                    ['Most restrictive marking', TLP_LABEL[partner.max_tlp]],
                    [
                      'Samples',
                      partner.allows_samples ? 'Accepted (encrypted archive)' : 'Not accepted',
                    ],
                    [
                      'Approved',
                      `${formatTimestamp(partner.approved_at)} by ${partner.approved_by}`,
                    ],
                    ['Agreement', <span className={styles.mono}>{partner.reference}</span>],
                  ]}
                />
              )}
              <Field label="Marking" error={fieldError('tlp')}>
                <Select<Tlp>
                  value={tlp}
                  onChange={setTlp}
                  options={markings.map((t) => ({ value: t, label: TLP_LABEL[t] }))}
                />
              </Field>
            </>
          )}
          <Checkbox
            label="Also send the sample, as an encrypted archive"
            checked={withSample && !noSample}
            disabled={!!noSample}
            title={noSample || undefined}
            onChange={(e) => setWithSample(e.target.checked)}
          />
          <Field
            label="Case reference (optional)"
            hint="At most 128 characters"
            error={fieldError('case_id')}
          >
            <TextInput value={caseId} onChange={(e) => setCaseId(e.target.value)} maxLength={128} />
          </Field>
        </ReasonDialog>
      )}
    </Card>
  );
}
