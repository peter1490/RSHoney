import { useEffect } from 'react';
import { Outlet, useLocation } from 'react-router';
import { RequireAuth } from '@/auth';
import { usePersistentState } from '@/lib/hooks/usePersistentState';
import { MODULES } from '@/modules/registry';
import { TimeProvider } from '../time';
import { Sidebar } from './Sidebar';
import { TopBar } from './TopBar';
import { useCapabilityList } from './useCapabilityList';
import styles from './Shell.module.css';

const isSidebarState = (v: string): v is 'expanded' | 'collapsed' =>
  v === 'expanded' || v === 'collapsed';

function DocumentTitle() {
  const { pathname } = useLocation();
  useEffect(() => {
    const module = MODULES.find((m) => pathname === m.path || pathname.startsWith(`${m.path}/`));
    document.title = module ? `${module.title} · RSHoney` : 'RSHoney console';
  }, [pathname]);
  return null;
}

/** What the server has not configured, read for the whole session. */
function Capabilities() {
  useCapabilityList();
  return null;
}

/** Signed-in layout: skip link, sidebar, top bar, and the routed page in <main>. */
export function AppShell() {
  const [sidebar, setSidebar] = usePersistentState('rsh.sidebar', 'expanded', isSidebarState);
  const collapsed = sidebar === 'collapsed';
  return (
    <RequireAuth>
      <TimeProvider>
        <DocumentTitle />
        <Capabilities />
        <div className={styles.shell} data-collapsed={collapsed}>
          <a href="#main" className={styles.skip}>
            Skip to content
          </a>
          <Sidebar
            collapsed={collapsed}
            onToggle={() => setSidebar(collapsed ? 'expanded' : 'collapsed')}
          />
          <div className={styles.main}>
            <TopBar />
            <main id="main" tabIndex={-1} className={styles.content}>
              <Outlet />
            </main>
          </div>
        </div>
      </TimeProvider>
    </RequireAuth>
  );
}
