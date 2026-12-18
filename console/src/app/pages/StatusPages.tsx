import { Lock, MapPinOff } from 'lucide-react';
import { isRouteErrorResponse, Link, useLocation, useRouteError } from 'react-router';
import { EmptyState, ErrorState, Page } from '@/components';
import { paths } from '../paths';

export function NotFoundPage() {
  const { pathname } = useLocation();
  return (
    <Page>
      <EmptyState
        icon={<MapPinOff size={18} />}
        title="No page at this address"
        description={<code>{pathname}</code>}
        action={<Link to={paths.overview}>Go to the overview</Link>}
      />
    </Page>
  );
}

export function ForbiddenPage({ what }: { what: string }) {
  return (
    <Page>
      <EmptyState
        icon={<Lock size={18} />}
        title="Not available for your roles"
        description={`${what} needs a role you do not hold. Ask an administrator if you need access.`}
        action={<Link to={paths.overview}>Go to the overview</Link>}
      />
    </Page>
  );
}

/** Rendered by the router when a route throws while rendering or loading. */
export function RouteErrorPage() {
  const error = useRouteError();
  if (isRouteErrorResponse(error) && error.status === 404) return <NotFoundPage />;
  return (
    <Page>
      <ErrorState
        error={error}
        title="This page failed to render"
        onRetry={() => window.location.reload()}
      />
    </Page>
  );
}
