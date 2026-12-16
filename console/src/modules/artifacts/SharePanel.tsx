import { Send } from 'lucide-react';
import { useState } from 'react';
import type { ArtifactWithAnalysis, Tlp } from '@/api/schemas';
import { usePermission } from '@/auth';
import { Badge, Button, Card, Checkbox, Field, Select, TextInput } from '@/components';
import { formatTimestamp } from '@/lib/format';
import { ReasonDialog } from '../actors/ReasonDialog';
import { useOperation } from '../actors/useOperation';
import { TLPS } from './catalog';
import { useShareArtifact } from './data';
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
function sampleBlocker(artifact: ArtifactWithAnalysis, allowed: boolean, reason: string) {
  if (!allowed) return reason || 'Sending the sample also needs evidence.download';
  if (!artifact.sample_held) return 'The platform does not hold the bytes of this artifact';
  return '';
}

/**
 * Sharing with an established CTI partner (W6). Outward-facing: the confirmation names what
 * leaves the organisation, asks for the reason the API records and sends with the bundle, and the
 * marking. The API accepts only partners from the sharing configuration, at a marking they
 * accept, and refuses when no CTI platform is configured ("nothing was sent"). The contract
 * offers no list of partners, so the partner identifier is typed.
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
  const op = useOperation(onStale);
  const [open, setOpen] = useState(false);
  const [destination, setDestination] = useState('');
  const [tlp, setTlp] = useState<Tlp>('amber');
  const [withSample, setWithSample] = useState(false);
  const [caseId, setCaseId] = useState('');
  const blocker = perm.allowed ? '' : perm.reason || 'Needs feeds.publish';
  const noSample = sampleBlocker(artifact, download.allowed, download.reason);
  const fieldError = (f: string) => op.fieldErrors.find((e) => e.field === f)?.message;
  const dest = destination.trim();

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
          ready={dest.length >= 1 && dest.length <= 64 && caseId.length <= 128}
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
                    include_sample: withSample,
                    case_id: caseId.trim() || null,
                  }),
                { title: 'Shared with the partner', description: `Sent to ${dest}.` },
              )
              .then((ok) => ok && setOpen(false))
          }
        >
          <Field
            label="Partner identifier"
            hint="As listed in the sharing configuration (for example national-cert); the API refuses any other destination"
            error={fieldError('destination')}
          >
            <TextInput
              value={destination}
              onChange={(e) => setDestination(e.target.value)}
              maxLength={64}
            />
          </Field>
          <Field label="Marking">
            <Select<Tlp>
              value={tlp}
              onChange={setTlp}
              options={TLPS.map((t) => ({ value: t, label: TLP_LABEL[t] }))}
            />
          </Field>
          <Checkbox
            label="Also send the sample, as an encrypted archive"
            checked={withSample}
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
