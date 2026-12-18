import { Link } from 'react-router';
import { ROLE_TITLES } from '@/api/generated/meta';
import { Card, ErrorState, KeyValues, Page, PageHeader, SkeletonText, When } from '@/components';
import { useTimeRange } from '@/app/time';
import { useSsoSettings } from './data';
import { AdminNav, Mono, styles } from './ui';
import { paths } from '@/app/paths';
import { Gate } from '@/components/access';

/**
 * Single sign-on settings, read-only. What the identity provider does (multi-factor
 * authentication, accounts, group membership) is configured there, not here; changes to these
 * settings go through a two-person administrative change.
 */
export function SsoPage() {
  return (
    <Page>
      <PageHeader
        title="Single sign-on"
        description="The identity provider the API trusts and how its groups map to roles. Read-only here."
        breadcrumbs={[{ label: 'Administration', to: paths.admin }, { label: 'Single sign-on' }]}
      />
      <AdminNav />
      <Gate operation="getSsoSettings">
        <SsoBody />
      </Gate>
    </Page>
  );
}

function SsoBody() {
  const { now } = useTimeRange();
  const q = useSsoSettings();
  if (q.isError) return <ErrorState error={q.error} onRetry={() => void q.refetch()} />;
  const v = q.data;
  if (!v)
    return (
      <div aria-busy="true" aria-label="Loading sign-on settings">
        <SkeletonText lines={8} lineHeight={16} />
      </div>
    );
  const s = v.settings;
  return (
    <div className={styles.stack}>
      <p className={styles.note}>
        Configured outside the console: user accounts, passwords, multi-factor authentication and
        group membership live in the identity provider; client secrets are never stored by RSHoney.
        Changing the settings below takes two administrators: request it from{' '}
        <Link to={paths.adminChanges}>Admin changes</Link>.
      </p>
      {!v.configured || !s ? (
        <p className={styles.warning}>
          No settings were stored through the API: the deployment configuration of the API applies,
          and the console cannot read it.
        </p>
      ) : (
        <>
          <Card title="Identity provider">
            <KeyValues
              items={[
                ['Issuer', <Mono key="i">{s.issuer}</Mono>],
                ['Audiences', s.audiences.join(', ')],
                [
                  'Key set',
                  s.jwks_uri ? <Mono key="j">{s.jwks_uri}</Mono> : 'Discovered from the issuer',
                ],
                ['Groups claim', s.groups_claim ?? 'groups'],
                ['Scopes', (s.scopes ?? []).join(' ') || '—'],
                [
                  'Console client',
                  s.console_client_id ? <Mono key="c">{s.console_client_id}</Mono> : '—',
                ],
                [
                  'Command-line client',
                  s.cli_client_id ? <Mono key="l">{s.cli_client_id}</Mono> : '—',
                ],
                ['Clock skew allowed', `${s.clock_skew_seconds ?? 60} s`],
              ]}
            />
          </Card>
          <Card title="Groups and roles">
            <table className={styles.table} aria-label="Group to role mapping">
              <thead>
                <tr>
                  <th scope="col">Group</th>
                  <th scope="col">Role</th>
                  <th scope="col">What the role does</th>
                </tr>
              </thead>
              <tbody>
                {s.role_map.map((m, i) => (
                  <tr key={`${m.group}:${m.role}:${i}`}>
                    <td className={styles.mono}>{m.group}</td>
                    <td>{m.role}</td>
                    <td>{ROLE_TITLES[m.role]}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </Card>
        </>
      )}
      <Card title="Last change">
        <KeyValues
          items={[
            ['Revision', String(v.revision)],
            ['Changed', v.updated_at ? <When key="u" at={v.updated_at} now={now} /> : '—'],
            ['Changed by', v.updated_by ?? '—'],
            [
              'Approved change',
              v.approval ? (
                <Link key="a" to={paths.adminChange(v.approval)}>
                  {v.approval}
                </Link>
              ) : (
                '—'
              ),
            ],
          ]}
        />
      </Card>
    </div>
  );
}
