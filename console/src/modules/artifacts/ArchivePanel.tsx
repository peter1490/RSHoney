import { Download, PackageOpen } from 'lucide-react';
import { useState } from 'react';
import type { ArchiveJob, ArtifactWithAnalysis } from '@/api/schemas';
import { usePermission } from '@/auth';
import { Button, Card, Checkbox, Field, TextInput, describeError, useToast } from '@/components';
import { formatBytes } from '@/lib/bytes';
import { formatTimestamp } from '@/lib/format';
import { ReasonDialog } from '../actors/ReasonDialog';
import { useOperation } from '../actors/useOperation';
import { useArchiveDownload, useCreateArchive } from './data';
import styles from './artifacts.module.css';

const ENCRYPTION_LABEL: Record<ArchiveJob['encryption'], string> = {
  aes256: 'AES-256',
  zip_crypto: 'ZipCrypto (weak, readable by any unzip)',
};

/** Why an archive cannot be built from here, or '' when it can. */
export function archiveBlocker(artifact: ArtifactWithAnalysis, allowed: boolean, reason: string) {
  if (!allowed) return reason || 'Needs evidence.download';
  if (!artifact.sample_held) return 'The platform does not hold the bytes of this artifact';
  return '';
}

function passwordText(job: ArchiveJob) {
  return job.password === 'conventional'
    ? 'the conventional password “infected”'
    : 'the password you chose (not stored, not shown)';
}

/** Saves one archive as an attachment; refusals become a toast. */
function DownloadButton({ job, label }: { job: ArchiveJob; label: string }) {
  const perm = usePermission('evidence.download');
  const download = useArchiveDownload();
  const toast = useToast();
  const [busy, setBusy] = useState(false);
  const blocked = !perm.allowed
    ? perm.reason || 'Needs evidence.download'
    : job.status !== 'ready'
      ? 'The archive is not ready'
      : '';
  return (
    <Button
      size="sm"
      icon={<Download size={14} aria-hidden="true" />}
      disabled={!!blocked}
      title={blocked || undefined}
      loading={busy}
      onClick={() => {
        setBusy(true);
        download(job)
          .catch((err: unknown) =>
            toast.show({
              title: 'Download failed',
              description: describeError(err),
              tone: 'danger',
            }),
          )
          .finally(() => setBusy(false));
      }}
    >
      {label}
    </Button>
  );
}

/**
 * Safe download (W6): the sample leaves the vault only inside an encrypted archive the API
 * builds, audited with the requester and the reason before a byte is read (202 with the archive
 * record). The archive is then saved as an attachment through `downloadObject`; nothing is ever
 * opened or rendered here. Earlier archives are listed with their custody data.
 */
export function ArchivePanel({ artifact }: { artifact: ArtifactWithAnalysis }) {
  const perm = usePermission('evidence.download');
  const create = useCreateArchive();
  const op = useOperation();
  const [open, setOpen] = useState(false);
  const [caseId, setCaseId] = useState('');
  const [custom, setCustom] = useState(false);
  const [password, setPassword] = useState('');
  const [built, setBuilt] = useState<ArchiveJob | null>(null);
  const blocker = archiveBlocker(artifact, perm.allowed, perm.reason);
  const fieldError = (f: string) => op.fieldErrors.find((e) => e.field === f)?.message;

  const close = () => {
    setOpen(false);
    // The archive password lives only while the dialog is open.
    setPassword('');
  };

  return (
    <Card
      title="Safe download"
      subtitle="Only as an encrypted archive; never opened here"
      actions={
        <Button
          size="sm"
          icon={<PackageOpen size={14} aria-hidden="true" />}
          disabled={!!blocker}
          title={blocker || undefined}
          onClick={() => {
            op.reset();
            setCaseId('');
            setCustom(false);
            setPassword('');
            setOpen(true);
          }}
        >
          Build an encrypted archive…
        </Button>
      }
    >
      <div className={styles.form}>
        {built && (
          <div className={`${styles.banner} ${styles.bannerInfo}`} role="status">
            <span>
              Archive ready: {formatBytes(built.archive_size)}, {ENCRYPTION_LABEL[built.encryption]}
              , protected by {passwordText(built)}.
            </span>
            <DownloadButton job={built} label="Download the archive" />
          </div>
        )}
        {artifact.archives.length === 0 ? (
          <p className={styles.muted}>No archive was built for this artifact.</p>
        ) : (
          <ul className={styles.plainList} aria-label="Archives built">
            {artifact.archives.map((a) => (
              <li key={a.id} className={styles.historyItem}>
                <span>
                  <span className="num">{formatTimestamp(a.requested_at)}</span> · {a.requested_by}{' '}
                  · {formatBytes(a.archive_size)} · {ENCRYPTION_LABEL[a.encryption]} ·{' '}
                  {a.password === 'conventional' ? 'password “infected”' : 'own password'}
                  {a.case_id ? ` · case ${a.case_id}` : ''}
                  <br />
                  <span className={styles.muted}>{a.reason}</span>
                </span>
                <DownloadButton job={a} label="Download" />
              </li>
            ))}
          </ul>
        )}
      </div>
      {open && (
        <ReasonDialog
          title="Build an encrypted archive?"
          description="The sample leaves the vault only inside a password-protected archive. The request is recorded in the audit log with your reason before a byte is read. Open the archive only in an isolated analysis environment."
          confirm="Build the archive"
          minReason={10}
          maxReason={1000}
          ready={caseId.length <= 128 && (!custom || password.length > 0)}
          busy={op.busy}
          error={op.error}
          fieldErrors={op.fieldErrors}
          onClose={close}
          onConfirm={(reason) =>
            void op
              .run(
                () =>
                  create
                    .run(artifact.sha256, {
                      reason,
                      case_id: caseId.trim() || null,
                      password: custom ? password : null,
                    })
                    .then((r) => setBuilt(r.body)),
                { title: 'Archive built', description: 'Download it from the Safe download card.' },
              )
              .then((ok) => ok && close())
          }
        >
          <Field
            label="Case reference (optional)"
            hint="At most 128 characters"
            error={fieldError('case_id')}
          >
            <TextInput value={caseId} onChange={(e) => setCaseId(e.target.value)} maxLength={128} />
          </Field>
          <Checkbox
            label="Use my own archive password instead of “infected”"
            checked={custom}
            onChange={(e) => setCustom(e.target.checked)}
          />
          {custom && (
            <Field
              label="Archive password"
              hint="1–128 printable ASCII characters; the API neither stores nor shows it"
              error={fieldError('password')}
            >
              <TextInput
                type="password"
                autoComplete="new-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                maxLength={128}
              />
            </Field>
          )}
        </ReasonDialog>
      )}
    </Card>
  );
}
