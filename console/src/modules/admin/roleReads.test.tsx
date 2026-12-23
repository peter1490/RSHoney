import { screen, waitFor } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { paths } from '@/app/paths';
import type { Role } from '@/api/schemas';
import { renderApp, testRuntime } from '@/test/utils';

/** The operations a page asked for, read once it says it is done. */
function asked(role: Role, path: string) {
  const runtime = testRuntime({ roles: [role] });
  const call = vi.spyOn(runtime.transport, 'call');
  renderApp({ path, runtime });
  return () => call.mock.calls.map(([id]) => id as string);
}

describe('what a role may not read is not asked for', () => {
  it.each([
    ['listApiKeys', paths.apiKeys],
    ['listGrants', paths.grants],
    ['listIntegrations', paths.integrations],
    ['listLicences', paths.licences],
    ['listBackups', paths.backups],
  ])('%s, by an auditor', async (operation, path) => {
    const calls = asked('auditor', path);
    expect(await screen.findByText('Not available with your roles')).toBeInTheDocument();
    await waitFor(() => expect(calls()).toContain('whoAmI'));
    expect(calls()).not.toContain(operation);
  });

  it('listApprovals, by a viewer on a fleet page', async () => {
    const calls = asked('viewer', paths.internalRanges);
    await waitFor(() => expect(calls()).toContain('getInternalRanges'));
    expect(await screen.findByRole('heading', { level: 1 })).toBeInTheDocument();
    expect(calls()).not.toContain('listApprovals');
  });
});
