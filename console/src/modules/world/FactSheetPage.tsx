import { Download } from 'lucide-react';
import { useState } from 'react';
import { Link, useParams } from 'react-router';
import { paths } from '@/app/paths';
import {
  Badge,
  Button,
  Card,
  EmptyState,
  ErrorState,
  Page,
  PageHeader,
  SkeletonText,
  describeError,
} from '@/components';
import { EntityLink, JsonTree } from '@/investigation';
import { downloadFile, safeFileName, toJson } from '@/lib/export';
import { formatInt, formatTimestamp } from '@/lib/format';
import { useFactSheet } from './data';
import { FindingPath } from './WorldPage';
import { worldPaths } from './paths';
import styles from './world.module.css';

/**
 * Everything a persona shows an attacker, on one sheet (docs/05 §2.10). Every read is audited by
 * the API; honey passwords are shown to `deception.manage` holders only (`[redacted]` otherwise).
 * The export is a fresh read through the API, saved as JSON.
 */
export function FactSheetPage() {
  const { id = '' } = useParams();
  const q = useFactSheet(id);
  const [exportError, setExportError] = useState<unknown>(null);
  const sheet = q.data ?? null;
  const breadcrumbs = [
    { label: 'World builder', to: paths.world },
    { label: sheet?.persona ?? id },
  ];

  const exportSheet = async () => {
    setExportError(null);
    const r = await q.refetch();
    if (r.error || !r.data) {
      setExportError(r.error ?? new Error('No fact sheet'));
      return;
    }
    downloadFile(
      `${safeFileName(`fact-sheet-${r.data.persona}`)}.json`,
      toJson(r.data),
      'application/json',
    );
  };

  if (q.isError)
    return (
      <Page>
        <PageHeader title={id} breadcrumbs={breadcrumbs} />
        <ErrorState error={q.error} onRetry={() => void q.refetch()} />
      </Page>
    );
  if (!sheet)
    return (
      <Page>
        <PageHeader title={id} breadcrumbs={breadcrumbs} />
        <SkeletonText lines={10} />
      </Page>
    );

  const w = sheet.world ?? null;
  return (
    <Page>
      <PageHeader
        title={`Fact sheet of ${sheet.persona}`}
        breadcrumbs={breadcrumbs}
        description={`What ${sheet.identity.fqdn ?? sheet.identity.hostname} shows an attacker, as of ${formatTimestamp(sheet.generated_at)} (revision ${sheet.revision}).`}
        meta={
          w?.blocking ? (
            <Badge tone="danger">Not deployable: error-level findings</Badge>
          ) : (
            <Badge tone="success">Deployable</Badge>
          )
        }
        actions={
          <Button
            icon={<Download size={14} aria-hidden="true" />}
            loading={q.isFetching}
            title="A fresh read through the API (audited), saved as JSON; honey passwords appear only if your role sees them"
            onClick={() => void exportSheet()}
          >
            Export fact sheet
          </Button>
        }
      />
      {exportError ? (
        <p className={styles.danger} role="alert">
          Export failed. {describeError(exportError)}
        </p>
      ) : null}
      <div className={styles.panel}>
        <div className={styles.sheet}>
          <Card title="Identity">
            <dl className={styles.facts}>
              <dt>Host name</dt>
              <dd className="mono">{sheet.identity.hostname}</dd>
              <dt>Fully qualified name</dt>
              <dd className="mono">{sheet.identity.fqdn ?? '—'}</dd>
              <dt>DNS domain</dt>
              <dd className="mono">{sheet.identity.dns_domain ?? '—'}</dd>
              <dt>Forest</dt>
              <dd className="mono">{sheet.identity.forest ?? '—'}</dd>
              <dt>NetBIOS</dt>
              <dd className="mono">
                {sheet.identity.netbios_domain ?? '—'}\{sheet.identity.netbios_name ?? '—'}
              </dd>
              <dt>World</dt>
              <dd>
                {w?.world ? (
                  <Link to={worldPaths.world(w.world)}>{w.organisation ?? w.reference}</Link>
                ) : (
                  <span>
                    {w?.reference ?? '—'} <Badge tone="danger">No registered world</Badge>
                  </span>
                )}
              </dd>
            </dl>
          </Card>
          <Card title="System">
            <dl className={styles.facts}>
              <dt>Operating system</dt>
              <dd>
                {sheet.os.name} {sheet.os.version}
                {sheet.os.edition ? ` ${sheet.os.edition}` : ''}
                {sheet.os.build ? ` (build ${sheet.os.build})` : ''}
              </dd>
              <dt>Patch level</dt>
              <dd>
                {sheet.patch
                  ? `${sheet.patch.level}, installed ${formatTimestamp(sheet.patch.installed)}`
                  : '—'}
              </dd>
              <dt>Time zone</dt>
              <dd>{sheet.timezone}</dd>
              <dt>Installed</dt>
              <dd>{formatTimestamp(sheet.install_date)}</dd>
              <dt>Last boot</dt>
              <dd>
                {formatTimestamp(sheet.last_boot)} ({formatInt(sheet.uptime_days)} days of uptime)
              </dd>
            </dl>
          </Card>
        </div>
        {sheet.findings.length > 0 && (
          <Card title="Findings">
            <ul className={styles.list} aria-label="Fact sheet findings">
              {sheet.findings.map((f, i) => (
                <li key={i}>
                  <Badge
                    tone={
                      f.severity === 'error'
                        ? 'danger'
                        : f.severity === 'warning'
                          ? 'warning'
                          : 'neutral'
                    }
                  >
                    {f.severity}
                  </Badge>{' '}
                  <span className="mono">{f.code}</span> at{' '}
                  {w?.world ? (
                    <FindingPath worldId={w.world} path={f.path} />
                  ) : (
                    <span className="mono">{f.path}</span>
                  )}
                  : {f.message}
                </li>
              ))}
            </ul>
          </Card>
        )}
        <Card title="Accounts" flush>
          <table className={styles.table} aria-label="Accounts">
            <thead>
              <tr>
                <th scope="col">User name</th>
                <th scope="col">Display name</th>
                <th scope="col">Role</th>
                <th scope="col">E-mail</th>
                <th scope="col">Services</th>
                <th scope="col">Honey password</th>
              </tr>
            </thead>
            <tbody>
              {sheet.accounts.map((a) => (
                <tr key={a.username}>
                  <td className="mono">
                    {a.username} {a.honey && <Badge tone="accent">Honey</Badge>}
                    {a.disabled && <Badge>Disabled</Badge>}
                  </td>
                  <td>{a.display_name ?? '—'}</td>
                  <td>{a.role}</td>
                  <td className="mono">{a.email ?? '—'}</td>
                  <td>{a.services.join(', ')}</td>
                  <td className="mono">{a.password ?? '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </Card>
        <Card title="Addresses and certificates">
          <ul className={styles.list} aria-label="Addresses">
            {sheet.addresses.map((a) => (
              <li key={a.ip} className="mono">
                {a.interface ?? 'interface'}: {a.ip}
                {a.prefix_len !== null && a.prefix_len !== undefined ? `/${a.prefix_len}` : ''}
              </li>
            ))}
          </ul>
          <table className={styles.table} aria-label="Certificates">
            <thead>
              <tr>
                <th scope="col">Subject</th>
                <th scope="col">Names</th>
                <th scope="col">Issuer</th>
                <th scope="col">Valid until (UTC)</th>
              </tr>
            </thead>
            <tbody>
              {sheet.certificates.map((c) => (
                <tr key={c.id}>
                  <td className="mono">{c.subject_cn}</td>
                  <td className="mono">{c.subject_alt_names.join(', ')}</td>
                  <td>{c.self_signed ? 'Self-signed' : (c.issuer_cn ?? '—')}</td>
                  <td className="num">
                    {formatTimestamp(c.not_after)} ({formatInt(c.days_left)} days)
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </Card>
        <Card title="Decoys using this persona">
          {sheet.decoys.length === 0 ? (
            <EmptyState title="No decoy uses it" />
          ) : (
            <ul className={styles.list}>
              {sheet.decoys.map((d) => (
                <li key={d.id}>
                  <EntityLink kind="decoy" id={d.id} label={d.name ?? d.id} /> ({d.lifecycle},{' '}
                  {d.exposure.replace(/_/g, ' ')}){' '}
                  <span className="mono">{d.addresses.join(', ')}</span>
                </li>
              ))}
            </ul>
          )}
        </Card>
        <Card title="Content mounted and product facts">
          <ul className={styles.list} aria-label="Content roots">
            {sheet.content_roots.map((c) => (
              <li key={c.source}>
                <span className="mono">{c.mount ?? c.name}</span> ←{' '}
                <span className="mono">{c.source}</span>
              </li>
            ))}
          </ul>
          <JsonTree value={sheet.facts} label="Product facts" copyable={false} />
        </Card>
      </div>
    </Page>
  );
}
