import { act, fireEvent, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { axeViolations } from '@/test/axe';
import { DIALOGS } from '@/test/dialogs';
import { everyRole } from '@/test/a11ySweep';
import { fill, recordsOf, splitRoute } from '@/test/pages';
import { renderApp } from '@/test/utils';

// Every dialog the pages offer on the mock: it has a name, passes axe, takes the focus, closes on
// Escape (the browser turns it into `cancel`, which jsdom does not: it is sent here) and gives
// the focus back to the button that opened it.

describe('accessibility of the dialogs', () => {
  it.each(DIALOGS)('%s: %s', { timeout: 60_000 }, async (route, button, title) => {
    const user = userEvent.setup();
    const runtime = everyRole();
    const { pattern, query } = splitRoute(route);
    const record = async () => {
      // A split needs an actor with two sources or more.
      if (title === 'Split sources out of this actor?') {
        const { items } = (await runtime.transport.call('listActors', { query: {} })).body;
        return items.find((a) => a.source_count > 1 && a.status === 'live')!.id;
      }
      return (await recordsOf(runtime.transport, pattern))[0]!;
    };
    const path = (pattern.includes(':') ? fill(pattern, await record()) : pattern) + query;
    renderApp({ path, runtime });
    const main = await screen.findByRole('main');
    const opener = await waitFor(() => {
      const found = within(main)
        .getAllByRole('button', { name: button })
        .find((b) => !(b as HTMLButtonElement).disabled);
      expect(found).toBeDefined();
      return found!;
    });
    opener.focus();
    await user.click(opener);
    const dialog = await screen.findByRole('dialog', { name: title });
    await waitFor(() => expect(dialog.querySelector('[aria-busy="true"]')).toBeNull());
    expect(await axeViolations(dialog)).toEqual([]);
    expect(dialog.contains(document.activeElement), 'focus is in the dialog').toBe(true);
    await act(async () => {
      fireEvent(dialog, new Event('cancel', { cancelable: true }));
    });
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    // The opener of another page (a sensor's switch) is gone: the page takes the focus.
    expect(document.activeElement, 'focus is back where the dialog came from').toBe(
      opener.isConnected ? opener : screen.getByRole('main'),
    );
  });
});
