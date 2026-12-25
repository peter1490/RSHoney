import { useEffect, useRef, useState } from 'react';
import { Outlet, useLocation } from 'react-router';
import { useOverdueState } from '@/api/overdue';
import { RequireAuth } from '@/auth';
import { OverdueNotice } from '@/components/OverdueNotice';
import { useMediaQuery } from '@/lib/hooks/useMediaQuery';
import { usePersistentState } from '@/lib/hooks/usePersistentState';
import { MODULES } from '@/modules/registry';
import { TimeProvider } from '../time';
import { Sidebar } from './Sidebar';
import { TopBar } from './TopBar';
import { useCapabilityList } from './useCapabilityList';
import styles from './Shell.module.css';

/** Below this width the sidebar would leave the page too little (a tablet held upright). */
export const NARROW = '(max-width: 899px)';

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

/**
 * After a move to another page: the focus lost with the page left goes to the new one, and its
 * title is said to a screen reader (the browser says nothing when a script changes the page).
 */
function PageChange() {
  const { pathname } = useLocation();
  const from = useRef(pathname);
  const [said, setSaid] = useState('');
  useEffect(() => {
    if (from.current === pathname) return;
    from.current = pathname;
    if (!document.activeElement || document.activeElement === document.body)
      document.getElementById('main')?.focus();
    // A page's code and data may arrive after the move.
    let left = 50;
    let timer = window.setTimeout(say, 0);
    function say() {
      const title = document.querySelector('#main h1')?.textContent;
      if (title) setSaid(`Opened ${title}`);
      else if (left-- > 0) timer = window.setTimeout(say, 100);
    }
    return () => window.clearTimeout(timer);
  }, [pathname]);
  return (
    <p className="visually-hidden" aria-live="polite">
      {said}
    </p>
  );
}

/** What the server has not configured, read for the whole session. */
function Capabilities() {
  useCapabilityList();
  return null;
}

/** Changes with no answer, above the page unless a dialog is open and says it. */
function UnansweredChanges() {
  const { dialog } = useOverdueState();
  return dialog === null ? <OverdueNotice className={styles.notices} /> : null;
}

/** Signed-in layout: skip link, sidebar, top bar, and the routed page in <main>. */
export function AppShell() {
  const [sidebar, setSidebar] = usePersistentState('rsh.sidebar', 'expanded', isSidebarState);
  // In a narrow window the sidebar shows its icons only, until it is opened there; that choice
  // is not the one kept for wide windows.
  const narrow = useMediaQuery(NARROW);
  const [openNarrow, setOpenNarrow] = useState(false);
  const collapsed = narrow ? !openNarrow : sidebar === 'collapsed';
  const toggle = () =>
    narrow ? setOpenNarrow((o) => !o) : setSidebar(collapsed ? 'expanded' : 'collapsed');
  return (
    <RequireAuth>
      <TimeProvider>
        <DocumentTitle />
        <PageChange />
        <Capabilities />
        <div className={styles.shell} data-collapsed={collapsed}>
          <a href="#main" className={styles.skip}>
            Skip to content
          </a>
          <Sidebar collapsed={collapsed} onToggle={toggle} />
          <div className={styles.main}>
            <TopBar />
            <main id="main" tabIndex={-1} className={styles.content}>
              <UnansweredChanges />
              <Outlet />
            </main>
          </div>
        </div>
      </TimeProvider>
    </RequireAuth>
  );
}
