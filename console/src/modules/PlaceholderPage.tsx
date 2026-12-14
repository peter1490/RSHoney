import { Construction } from 'lucide-react';
import { Link, useParams } from 'react-router';
import { paths } from '@/app/paths';
import { Card, EmptyState, Page, PageHeader } from '@/components';
import { ENTITY_KIND_LABEL, type EntityKind } from '@/domain/vocab';
import { quoteValue } from '@/lib/query';
import { MODULE_BY_ID } from './registry';
import type { ModuleId } from './types';
import styles from './PlaceholderPage.module.css';

/** Session-search field that finds the sessions of an entity shown on a placeholder detail page. */
const ENTITY_QUERY_FIELD: Partial<Record<EntityKind, string>> = {
  decoy: 'rshoney.decoy.id',
  actor: 'rshoney.actor.id',
  vulnerability: 'rshoney.attribution.vuln',
};

export interface PlaceholderPageProps {
  moduleId: ModuleId;
  /** For detail routes (`/actors/:id`…): the entity kind, read from the `:id` parameter. */
  entity?: EntityKind;
}

/**
 * A routed module that is not built yet: its purpose and planned features (docs/05), so that
 * navigation and entity links never dead-end. Replace with the real page in `src/modules/<id>/`.
 */
export function PlaceholderPage({ moduleId, entity }: PlaceholderPageProps) {
  const module = MODULE_BY_ID[moduleId];
  const { id = '' } = useParams();
  const field = entity ? ENTITY_QUERY_FIELD[entity] : undefined;
  const title = entity ? `${ENTITY_KIND_LABEL[entity]} ${id}` : module.title;
  return (
    <Page>
      <PageHeader
        title={title}
        description={module.summary}
        breadcrumbs={entity ? [{ label: module.title, to: module.path }, { label: id }] : undefined}
      />
      <div className={styles.body}>
        <Card title="Not built yet">
          <EmptyState
            icon={<Construction size={18} />}
            title={`${module.title} is a placeholder`}
            description={
              <>
                This module is routed so that links and bookmarks work. Its page will be built in{' '}
                <code>src/modules/{module.id}/</code>.
              </>
            }
            action={
              field ? (
                <Link to={paths.sessionsQuery(`${field}:${quoteValue(id)}`)}>
                  Search the sessions of this {ENTITY_KIND_LABEL[entity ?? 'decoy'].toLowerCase()}
                </Link>
              ) : entity === 'artifact' ? (
                <Link to={paths.sessionsQuery(`rshoney.artifacts>0`)}>
                  Search sessions that dropped files
                </Link>
              ) : undefined
            }
          />
        </Card>
        <Card title="Planned">
          <ul className={styles.features}>
            {module.features.map((f) => (
              <li key={f}>{f}</li>
            ))}
          </ul>
          <p className={styles.meta} style={{ marginTop: 'var(--space-5)' }}>
            Specified in {module.docRef}.
          </p>
        </Card>
      </div>
    </Page>
  );
}
