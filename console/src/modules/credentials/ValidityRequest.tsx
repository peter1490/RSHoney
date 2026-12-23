import { ShieldQuestion } from 'lucide-react';
import { useNotConfigured } from '@/api';
import { useState } from 'react';
import { Link, useLocation } from 'react-router';
import type { CredentialAttempt, ValidityCheckView } from '@/api/schemas';
import { withGlobalParams } from '@/app/navigation';
import { usePermission } from '@/auth';
import { Button, Card, ReasonDialog, useOperation, NotConfiguredNotice } from '@/components';
import { formatTimestamp } from '@/lib/format';
import { useRequestValidityCheck } from './data';
import styles from './credentials.module.css';
import { paths } from '@/app/paths';

/** Why a validity check cannot be requested from here, or '' when it can be asked for. */
export function validityBlocker(attempt: CredentialAttempt, allowed: boolean, reason: string) {
  if (!allowed) return reason || 'Needs a named grant for credentials.cleartext';
  if (attempt.secret_kind !== 'plaintext')
    return 'Only an attempt with a clear-text password can be checked';
  return '';
}

/**
 * Requests a check of whether an attempted pair is a valid corporate credential
 * (`checkCredentialValidity`). Checks are off by default (decision D7) and only the API knows
 * whether this deployment enabled them, so the page never claims they are on: it files the
 * request and shows the API's answer. When the API accepts (202), a second person holding the
 * grant must approve before the request expires; the check then runs once.
 */
export function ValidityRequest({ attempt }: { attempt: CredentialAttempt }) {
  const { search } = useLocation();
  const perm = usePermission('credentials.cleartext');
  const request = useRequestValidityCheck();
  const op = useOperation();
  const [open, setOpen] = useState(false);
  const [filed, setFiled] = useState<ValidityCheckView | null>(null);
  // A server with no checker says so before anything is asked.
  const missing = useNotConfigured('checkCredentialValidity');
  const blocker = validityBlocker(attempt, perm.allowed, perm.reason) || (missing?.detail ?? '');

  return (
    <Card
      title="Validity check"
      subtitle="Is this pair a live corporate credential? Off by default (decision D7)"
      actions={
        <Button
          size="sm"
          icon={<ShieldQuestion size={14} aria-hidden="true" />}
          disabled={!!blocker}
          title={blocker || undefined}
          onClick={() => {
            op.reset();
            setOpen(true);
          }}
        >
          Request a validity check…
        </Button>
      }
    >
      <div className={styles.form}>
        <NotConfiguredNotice operation="checkCredentialValidity" />
        <p className={styles.muted} role="note">
          Validity checks are off unless the deployment enables them with a recorded approval. The
          API refuses a request while they are off, and nothing is checked. When they are on, a
          second person holding the grant approves the request before it expires, and the check runs
          once.
        </p>
        {filed && (
          <div className={`${styles.banner} ${styles.bannerInfo}`} role="status">
            <span>
              Request filed, waiting for a second person until {formatTimestamp(filed.expires_at)}:{' '}
              <Link to={withGlobalParams(paths.validityCheck(filed.id), search)}>
                open the request
              </Link>
              .
            </span>
          </div>
        )}
      </div>
      {open && (
        <ReasonDialog
          title="Request a validity check?"
          description="Say why the check is needed (the incident, the identity team's request). The reason is recorded with the request and in the audit log."
          confirm="Request the check"
          minReason={10}
          maxReason={1000}
          busy={op.busy}
          error={op.error}
          disabledReason={op.notConfigured}
          fieldErrors={op.fieldErrors}
          onClose={() => setOpen(false)}
          onConfirm={(reason) =>
            void op
              .run(
                () =>
                  request.run(attempt.id, reason).then((r) => {
                    setFiled(r.body);
                  }),
                {
                  title: 'Validity check requested',
                  description: 'A second person holding the grant must approve it.',
                },
              )
              .then((ok) => ok && setOpen(false))
          }
        />
      )}
    </Card>
  );
}
