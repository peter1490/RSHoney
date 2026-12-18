import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import type { ApprovalView } from '@/api/schemas';
import { Gate, GatedButton } from '@/components/access';
import {
  APPROVAL_KIND_LABEL,
  APPROVAL_KIND_PERMISSION,
  ApprovalNeeded,
  ApprovalRequest,
  ApprovalStatus,
  approvalKindLabel,
} from '@/components/approval';
import { renderWithProviders, testRuntime } from '@/test/utils';

const ID = 'apv_01jz8qk3m4n5p6q7r8s9t0v1w2';

describe('the "needs a second person" presentation', () => {
  it('names every approval kind and the permission the API checks for it', () => {
    expect(Object.keys(APPROVAL_KIND_PERMISSION).sort()).toEqual(
      Object.keys(APPROVAL_KIND_LABEL).sort(),
    );
    expect(approvalKindLabel('decoy.exposure')).toBe('Expose a decoy to the internet');
    expect(approvalKindLabel('future.kind')).toBe('future.kind');
  });

  it('links a held change to its approval request and the inbox, keeping the time range', async () => {
    renderWithProviders(<ApprovalNeeded approvalId={ID} filed what="this feed" />, {
      path: '/sharing?range=7d',
    });
    const note = await screen.findByRole('note', { name: 'Approval requested' });
    expect(note).toHaveTextContent(
      'The API asks a second person to approve this feed: an approval request was filed.',
    );
    expect(screen.getByRole('link', { name: 'Open the approval request' })).toHaveAttribute(
      'href',
      `/admin/approvals/${ID}?range=7d`,
    );
    expect(screen.getByRole('link', { name: 'approvals inbox' })).toHaveAttribute(
      'href',
      '/admin/approvals?range=7d',
    );
  });

  it('points to the inbox when the API names no request', async () => {
    renderWithProviders(<ApprovalNeeded what="this publication" />);
    expect(await screen.findByRole('note')).toHaveTextContent(
      'The API asks a second person to approve this publication. Nothing changes',
    );
    expect(screen.queryByRole('link', { name: 'Open the approval request' })).toBeNull();
    expect(screen.getByRole('link', { name: 'approvals inbox' })).toBeInTheDocument();
  });

  it('shows a filed request with its kind, requester, expiry and page', async () => {
    const approval = {
      id: ID,
      kind: 'killswitch.release',
      summary: 'Release the kill switch of decoy edge-1',
      effective_status: 'pending',
      requested_by: 'dev-analyst',
      expires_at: '2026-12-15T12:00:00Z',
    } as ApprovalView;
    renderWithProviders(<ApprovalStatus approval={approval} />);
    const status = await screen.findByRole('status', { name: 'Approval request' });
    expect(status).toHaveTextContent('Pending approval — Release a kill switch');
    expect(status).toHaveTextContent('Nothing changes until a second person approves it');
    expect(within(status).getByRole('link', { name: ID })).toHaveAttribute(
      'href',
      `/admin/approvals/${ID}`,
    );
  });

  it('files a request with a reason, then shows it pending', async () => {
    const user = userEvent.setup();
    const runtime = testRuntime({ roles: ['deception'] });
    const decoys = await runtime.transport.call('listDecoys', { query: { limit: 1 } });
    const decoy = decoys.body.items[0]?.id ?? '';
    renderWithProviders(
      <ApprovalRequest
        kind="decoy.exposure"
        objectId={decoy}
        change={{ exposure: 'external_branded' }}
        what="Internet exposure of this decoy"
      />,
      { runtime },
    );
    const button = await screen.findByRole('button', { name: 'Request approval' });
    expect(button).toBeDisabled();
    await user.type(
      screen.getByLabelText('Reason for the request (recorded in the audit log)'),
      'Campaign needs it',
    );
    await user.click(button);
    expect(await screen.findByRole('status', { name: 'Approval request' })).toHaveTextContent(
      'Pending approval',
    );
  });

  it('says why a caller without the permission cannot file it', async () => {
    renderWithProviders(
      <ApprovalRequest kind="decoy.exposure" objectId="dcy_x" what="Internet exposure" />,
      { roles: ['viewer'] },
    );
    expect(await screen.findByText(/You cannot file this request:/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Request approval' })).toBeDisabled();
  });
});

describe('access controls', () => {
  it('gates a section and disables a button with the reason', async () => {
    renderWithProviders(
      <>
        <Gate operation="createApiKey">
          <p>Key form</p>
        </Gate>
        <GatedButton operation="createApiKey">Create key</GatedButton>
        <GatedButton operation="listAlerts" disabledReason="Closed already">
          Close
        </GatedButton>
      </>,
      { roles: ['viewer'] },
    );
    expect(await screen.findByText('Not available with your roles')).toBeInTheDocument();
    expect(screen.queryByText('Key form')).toBeNull();
    const create = screen.getByRole('button', { name: 'Create key' });
    expect(create).toBeDisabled();
    expect(create.getAttribute('title')).toBeTruthy();
    await waitFor(() =>
      expect(screen.getByRole('button', { name: 'Close' })).toHaveAttribute(
        'title',
        'Closed already',
      ),
    );
  });
});
