import { Card, Field, Page, PageHeader, Select } from '@/components';
import { isOneOf } from '@/domain/vocab';
import { useSearchParamState } from '@/lib/hooks/useSearchParamState';
import { CredentialList } from './NodeCredentials';
import { FleetNav, styles } from './ui';

const KINDS = ['sensor', 'farm_node'] as const;

/**
 * Every node credential (`listNodeCredentials`), never the tokens: issue one from a sensor's or
 * a farm node's page, revoke one here.
 */
export function CredentialsPage() {
  const [kindParam, setKind] = useSearchParamState('kind', '');
  const kind = isOneOf(KINDS, kindParam) ? kindParam : '';
  return (
    <Page>
      <PageHeader
        title="Node credentials"
        description="Bearer tokens the sensors and farm nodes pull their signed documents with. Issue one from a node's page; tokens are shown once and never kept."
      />
      <FleetNav />
      <div className={styles.filters}>
        <Field label="Node kind">
          <Select
            value={kind}
            onChange={setKind}
            options={[
              { value: '', label: 'Any' },
              { value: 'sensor', label: 'Sensors' },
              { value: 'farm_node', label: 'Farm nodes' },
            ]}
          />
        </Field>
      </div>
      <Card title="Credentials">
        <CredentialList q={kind ? `node_kind:${kind}` : ''} showNode />
      </Card>
    </Page>
  );
}
