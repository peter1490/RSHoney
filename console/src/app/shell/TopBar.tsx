import { Badge } from '@/components';
import { config } from '../config';
import { TimeRangePicker } from '../time';
import { GlobalSearch } from './GlobalSearch';
import { UserMenu } from './UserMenu';
import styles from './Shell.module.css';

const ENV_TONE = { development: 'info', staging: 'warning', production: 'danger' } as const;

/** Which environment this console talks to, and whether the data is mock. */
export function EnvironmentBadge() {
  return (
    <span className={styles.env}>
      <Badge tone={ENV_TONE[config.environment]} title={`Environment: ${config.environment}`}>
        {config.environment}
      </Badge>
      {config.api === 'mock' && (
        <Badge
          tone="accent"
          title="All data is generated in the browser from a seed; nothing is real"
        >
          mock data
        </Badge>
      )}
    </span>
  );
}

export function TopBar() {
  return (
    <header className={styles.topbar}>
      <GlobalSearch />
      <span className={styles.spacer} />
      <TimeRangePicker />
      <EnvironmentBadge />
      <UserMenu />
    </header>
  );
}
