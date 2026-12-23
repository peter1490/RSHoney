import { render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ScrollRegion } from './ScrollRegion';

afterEach(() => vi.restoreAllMocks());

/** jsdom lays nothing out: the widths are given. */
function widths(scroll: number, client: number) {
  vi.spyOn(HTMLElement.prototype, 'scrollWidth', 'get').mockReturnValue(scroll);
  vi.spyOn(HTMLElement.prototype, 'clientWidth', 'get').mockReturnValue(client);
}

describe('ScrollRegion', () => {
  it('is a named region the keyboard reaches while its content is wider than it', () => {
    widths(900, 600);
    render(
      <ScrollRegion label="Node credentials, scrolls sideways">
        <table />
      </ScrollRegion>,
    );
    const region = screen.getByRole('region', { name: 'Node credentials, scrolls sideways' });
    expect(region).toHaveAttribute('tabindex', '0');
  });

  it('adds no stop and no region where the content fits', () => {
    widths(600, 600);
    const { container } = render(
      <ScrollRegion label="Placements, scrolls sideways">
        <table />
      </ScrollRegion>,
    );
    expect(screen.queryByRole('region')).toBeNull();
    expect(container.firstElementChild).not.toHaveAttribute('tabindex');
  });
});
