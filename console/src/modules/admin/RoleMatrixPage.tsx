import { ROLE_TITLES, ROLES } from '@/api/generated/meta';
import type { MatrixRow, Mode, Role } from '@/api/schemas';
import { ErrorState, Page, PageHeader } from '@/components';
import { DataTable, type ColumnDef } from '@/investigation';
import { paths } from '@/app/paths';
import { Gate } from '@/components/access';
import { useRoleMatrix } from './data';
import { AdminNav, Mono, styles } from './ui';

const MODE_LABEL: Record<Mode, string> = {
  direct: 'Yes',
  named_grant: 'Named grant',
  two_person: 'Two people',
};

const modeOf = (row: MatrixRow, role: Role) => row.roles.find((r) => r.role === role)?.mode;

const label = (row: MatrixRow, role: Role) => {
  const mode = modeOf(row, role);
  return mode ? MODE_LABEL[mode] : 'No';
};

const COLUMNS: ColumnDef<MatrixRow>[] = [
  { id: 'capability', header: 'Capability', value: (r) => r.capability, width: 380 },
  {
    id: 'permission',
    header: 'Permission',
    value: (r) => r.permission,
    cell: (r) => <Mono>{r.permission}</Mono>,
    width: 190,
  },
  ...ROLES.map((role): ColumnDef<MatrixRow> => ({
    id: role,
    header: role,
    value: (r) => label(r, role),
    cell: (r) => (
      <span className={modeOf(r, role) ? undefined : styles.muted}>{label(r, role)}</span>
    ),
    width: 110,
  })),
];

/** The role matrix (docs/05 §4) as the server answers it, not as this console was built. */
export function RoleMatrixPage() {
  const matrix = useRoleMatrix();
  return (
    <Page>
      <PageHeader
        title="Role matrix"
        description="What each role may do, as the server applies it. “Named grant” needs a time-limited grant; “Two people” needs a second person."
        breadcrumbs={[{ label: 'Administration', to: paths.admin }, { label: 'Role matrix' }]}
      />
      <AdminNav />
      <Gate operation="getRoleMatrix">
        <div className={styles.stack}>
          {matrix.isError ? (
            <ErrorState error={matrix.error} onRetry={() => void matrix.refetch()} />
          ) : (
            <DataTable
              label="Role matrix"
              rows={matrix.data ?? []}
              columns={COLUMNS}
              rowKey={(r) => r.permission}
              stateKey="rm"
              loading={matrix.isPending}
              height={560}
              exportName="role-matrix"
            />
          )}
          <dl>
            {ROLES.map((role) => (
              <div key={role} className={styles.row}>
                <dt>
                  <Mono>{role}</Mono>
                </dt>
                <dd>{ROLE_TITLES[role]}</dd>
              </div>
            ))}
          </dl>
        </div>
      </Gate>
    </Page>
  );
}
