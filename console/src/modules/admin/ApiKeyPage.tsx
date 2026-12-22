import { Ban } from 'lucide-react';
import { useState } from 'react';
import { Link, useParams } from 'react-router';
import { isApiError } from '@/api';
import { useOperationAccess, usePermission } from '@/auth';
import {
  Button,
  Card,
  ConfirmDialog,
  describeError,
  ErrorState,
  KeyValues,
  Page,
  PageHeader,
  SkeletonText,
  useToast,
  When,
  failureTitle,
} from '@/components';
import { useTimeRange } from '@/app/time';
import { quoteValue } from '@/lib/query';
import { useApiKey, useRevokeApiKey } from './data';
import { AdminNav, CredentialStateBadge, Mono, styles } from './ui';
import { paths } from '@/app/paths';
import { Gate } from '@/components/access';

/** One API key (never its token) and its revocation. */
export function ApiKeyPage() {
  const { id = '' } = useParams();
  return (
    <Page>
      <Gate operation="getApiKey">
        <KeyBody id={id} />
      </Gate>
    </Page>
  );
}

function KeyBody({ id }: { id: string }) {
  const { now } = useTimeRange();
  const q = useApiKey(id);
  const revoke = useRevokeApiKey();
  const canRevoke = useOperationAccess('revokeApiKey');
  const audit = usePermission('audit.read');
  const toast = useToast();
  const [confirm, setConfirm] = useState(false);
  const k = q.data;

  if (q.isError) return <ErrorState error={q.error} onRetry={() => void q.refetch()} />;
  if (!k)
    return (
      <div aria-busy="true" aria-label="Loading key">
        <SkeletonText lines={6} lineHeight={16} />
      </div>
    );

  const revokeReason = !canRevoke.allowed
    ? canRevoke.reason
    : k.state === 'revoked'
      ? 'Already revoked'
      : '';

  const run = async () => {
    setConfirm(false);
    try {
      await revoke.run(k.id, k.etag);
      toast.show({
        title: 'Key revoked',
        description: 'Calls with its token now fail.',
        tone: 'success',
      });
    } catch (err) {
      if (isApiError(err) && err.isPreconditionFailed) {
        void q.refetch();
        toast.show({
          title: 'The key changed',
          description:
            'Someone changed it after it was loaded. It was reloaded: check it and retry.',
          tone: 'warning',
        });
      } else
        toast.show({
          title: failureTitle(err, 'Revocation failed', 'Revocation: outcome unknown'),
          description: describeError(err),
          tone: 'danger',
        });
    }
  };

  return (
    <>
      <PageHeader
        title={k.name}
        meta={<CredentialStateBadge state={k.state} />}
        description={k.description ?? undefined}
        breadcrumbs={[
          { label: 'Administration', to: paths.admin },
          { label: 'API keys', to: paths.apiKeys },
          { label: k.name },
        ]}
        actions={
          <Button
            variant="danger"
            icon={<Ban size={14} aria-hidden="true" />}
            disabled={!!revokeReason || revoke.isPending}
            title={revokeReason || undefined}
            onClick={() => setConfirm(true)}
          >
            Revoke
          </Button>
        }
      />
      <AdminNav />
      <Card title="Key">
        <KeyValues
          items={[
            ['Identifier', <Mono key="i">{k.id}</Mono>],
            ['Roles', k.roles.join(', ')],
            ['Owner', k.owner],
            ['Created', <When key="c" at={k.created_at} now={now} />],
            ['Expires', <When key="e" at={k.expires_at} now={now} />],
            ['Last used', <When key="u" at={k.last_used_at} now={now} />],
            ['Last used from', k.last_used_from ?? '—'],
            ['Revoked', <When key="r" at={k.revoked_at} now={now} />],
            ['Revoked by', k.revoked_by ?? '—'],
          ]}
        />
      </Card>
      <p className={styles.note}>
        The token was shown once, when the key was created. It cannot be read again: create a new
        key if it was lost.
      </p>
      {audit.allowed && (
        <p className={styles.muted}>
          <Link to={paths.auditQuery(`actor:${quoteValue(k.id)} OR object_id:${quoteValue(k.id)}`)}>
            Audit records of this key
          </Link>
        </p>
      )}
      {confirm && (
        <ConfirmDialog
          title="Revoke this key?"
          description={`Every tool using “${k.name}” loses access at once. This cannot be undone.`}
          confirmLabel="Revoke key"
          onClose={() => setConfirm(false)}
          onConfirm={() => void run()}
        />
      )}
    </>
  );
}
