import { Link } from 'react-router';
import { useAuth } from '@/auth';
import { Card, Page, PageHeader } from '@/components';
import { SECTIONS, styles } from './ui';

/**
 * Administration (docs/05 §2.16): the sections, each opened by the permission its API
 * operations need. Sections the caller's roles do not open are listed with the reason.
 */
export function AdminHomePage() {
  const { decideOperation } = useAuth();
  return (
    <Page>
      <PageHeader
        title="Administration"
        description="Sign-on, API keys, named grants, the audit log, retention, integrations, licences, backups and the two-person changes that keep the platform safe."
      />
      <div className={styles.grid}>
        {SECTIONS.map((s) => {
          const d = decideOperation(s.operation);
          return (
            <Card
              key={s.id}
              title={
                d.allowed ? (
                  <Link to={s.path} className={styles.cardLink}>
                    {s.label}
                  </Link>
                ) : (
                  s.label
                )
              }
            >
              <p className={styles.muted}>{s.description}</p>
              {!d.allowed && <p className={styles.reason}>{d.reason}</p>}
            </Card>
          );
        })}
      </div>
    </Page>
  );
}
