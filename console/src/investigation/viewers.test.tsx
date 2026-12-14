import { act, fireEvent, render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { Transaction } from '@/api/types';
import {
  AttackMatrix,
  BarList,
  ByteDiffViewer,
  EntityLink,
  heatLevel,
  heatThresholds,
  HttpExchangeView,
  JsonTree,
  linkFor,
  MAX_TICKS,
  RawBytesViewer,
  SessionTimeline,
  TerminalReplay,
  TimeSeriesChart,
} from '@/investigation';
import { utf8 } from '@/lib/bytes';

afterEach(() => {
  vi.useRealTimers();
});

describe('RawBytesViewer', () => {
  it('renders hex and text side by side with offsets', () => {
    render(<RawBytesViewer bytes={utf8('GET / HTTP/1.1\r\n\x00\xff')} label="Request bytes" />);
    const region = screen.getByRole('region', { name: /Request bytes/ });
    expect(region).toHaveTextContent('0x00000000');
    expect(region).toHaveTextContent('47 45 54'.replace(/ /g, ''));
    expect(within(region).getAllByText('G').length).toBeGreaterThan(0);
    expect(within(region).getByText('␍')).toBeInTheDocument();
  });

  it('opens a 1 MB body without rendering all of it, fast', () => {
    const bytes = new Uint8Array(1024 * 1024);
    for (let i = 0; i < bytes.length; i++) bytes[i] = (i * 31) & 0xff;
    const t0 = performance.now();
    const { container } = render(<RawBytesViewer bytes={bytes} label="Body" />);
    expect(performance.now() - t0).toBeLessThan(2000);
    expect(container.querySelectorAll('[data-o]').length).toBeLessThan(2 * 16 * 60);
    expect(screen.getAllByText(/1\.0 MB/).length).toBeGreaterThan(0);
  });

  it('switches to text mode for a 1 MB text body', async () => {
    const bytes = utf8('line of text\n'.repeat(80_000));
    render(<RawBytesViewer bytes={bytes} label="Body" />);
    await userEvent.click(screen.getByRole('button', { name: 'Text' }));
    const region = screen.getByRole('region', { name: /Body/ });
    expect(region).toHaveTextContent('line of text');
  });

  it('selects with Shift+arrows and copies the selection as hex and base64', async () => {
    const user = userEvent.setup();
    render(<RawBytesViewer bytes={utf8('ABCDEFGH')} label="Bytes" />);
    const region = screen.getByRole('region', { name: /Bytes/ });
    region.focus();
    await user.keyboard('{ArrowRight}{Shift>}{ArrowRight}{ArrowRight}{/Shift}');
    expect(screen.getByText(/selection .* \(3 B\)/)).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Copy' }));
    await user.click(screen.getByRole('menuitem', { name: /^Hex/ }));
    expect(await navigator.clipboard.readText()).toBe('424344');
    await user.click(screen.getByRole('button', { name: 'Copy' }));
    await user.click(screen.getByRole('menuitem', { name: /^Base64/ }));
    expect(await navigator.clipboard.readText()).toBe('QkNE');
  });

  it('jumps to an offset and rejects invalid ones', async () => {
    const user = userEvent.setup();
    render(<RawBytesViewer bytes={new Uint8Array(4096)} label="Zeros" />);
    const goto = screen.getByRole('textbox', { name: /Go to offset/ });
    await user.type(goto, '0x200{Enter}');
    expect(screen.getByText(/offset 0x00000200 \(512\)/)).toBeInTheDocument();
    await user.clear(goto);
    await user.type(goto, '0x99999{Enter}');
    expect(goto).toHaveAttribute('aria-invalid', 'true');
  });

  it('selects with the mouse (drag)', () => {
    render(<RawBytesViewer bytes={utf8('0123456789')} label="Digits" />);
    const region = screen.getByRole('region', { name: /Digits/ });
    const start = region.querySelector('[data-o="2"][data-col="h"]') as HTMLElement;
    const end = region.querySelector('[data-o="5"][data-col="h"]') as HTMLElement;
    fireEvent.mouseDown(start);
    fireEvent.mouseOver(end);
    fireEvent.mouseUp(window);
    expect(screen.getByText(/\(4 B\)/)).toBeInTheDocument();
  });
});

describe('ByteDiffViewer', () => {
  it('aligns reference and decoy and walks the differences', async () => {
    const reference = utf8('HTTP/1.1 200 OK\r\nServer: real\r\nX-A: 1\r\n\r\nbody\n');
    const decoy = utf8('HTTP/1.1 200 OK\r\nServer: fake\r\n\r\nbody\n');
    const { container } = render(<ByteDiffViewer reference={reference} decoy={decoy} />);
    expect(screen.getByText(/differing line/)).toBeInTheDocument();
    expect(container.querySelector('[data-kind="change"]')).not.toBeNull();
    expect(container.querySelector('[data-kind="delete"]')).not.toBeNull();
    await userEvent.click(screen.getByRole('button', { name: /Next difference/ }));
    expect(screen.getByText(/^1 \/ \d+$/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Positional hex' }));
    expect(screen.getByText(/differing row/)).toBeInTheDocument();
  });

  it('reports identical inputs', () => {
    render(<ByteDiffViewer reference={utf8('same')} decoy={utf8('same')} />);
    expect(screen.getByText(/Identical bytes/)).toBeInTheDocument();
  });
});

describe('HttpExchangeView', () => {
  const request = utf8(
    'POST /remote/logincheck HTTP/1.1\r\nhost: vpn.example\r\nX-Custom: a\r\nContent-Type: application/json\r\nContent-Length: 13\r\n\r\n{"user":"ab"}',
  );
  const response = utf8(
    'HTTP/1.1 200 OK\r\nServer: xxxxxxxx-xxxxx\r\nTransfer-Encoding: chunked\r\nContent-Type: text/html\r\n\r\n5\r\nhello\r\n0\r\n\r\n',
  );

  it('lists headers in wire order with exact casing and decodes bodies', () => {
    render(<HttpExchangeView request={request} response={response} />);
    const tables = screen.getAllByRole('table');
    const reqRows = within(tables[0] as HTMLElement)
      .getAllByRole('row')
      .slice(1);
    expect(reqRows.map((r) => within(r).getAllByRole('cell')[1]?.textContent)).toEqual([
      'host',
      'X-Custom',
      'Content-Type',
      'Content-Length',
    ]);
    expect(screen.getByRole('list', { name: /Request body \(JSON\)/ })).toHaveTextContent('"user"');
    expect(screen.getByText('chunked, decoded')).toBeInTheDocument();
    expect(screen.getByRole('region', { name: 'Response body' })).toHaveTextContent('hello');
  });

  it('jumps from a header to its exact bytes', async () => {
    render(<HttpExchangeView request={request} response={response} />);
    await userEvent.click(
      screen.getByRole('button', { name: 'Show bytes of header 2 (X-Custom)' }),
    );
    expect(screen.getAllByRole('region', { name: /bytes/ }).length).toBeGreaterThan(0);
    expect(screen.getAllByText(/selection .* \(11 B\)/).length).toBeGreaterThan(0);
  });

  it('shows anomalies and falls back to raw bytes for non-HTTP input', () => {
    render(<HttpExchangeView request={utf8('\x16\x03\x01\x02\x00garbage')} response={null} />);
    expect(screen.getByText(/Not parseable as HTTP/)).toBeInTheDocument();
    expect(screen.getByText(/No response sent/)).toBeInTheDocument();
  });
});

describe('JsonTree', () => {
  it('expands, collapses and pages large arrays', async () => {
    const value = {
      a: { b: { c: { d: 1 } } },
      list: Array.from({ length: 250 }, (_, i) => i),
      long: 'x'.repeat(900),
    };
    render(<JsonTree value={value} label="Event" defaultExpandDepth={2} />);
    expect(screen.getByText(/show 100 more of 150 remaining/)).toBeInTheDocument();
    await userEvent.click(screen.getByText(/show 100 more of 150 remaining/));
    expect(screen.getByText(/show 50 more of 50 remaining/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: /show all 900 characters/ }));
    const b = screen.getByRole('button', { name: /"b"/ });
    expect(b).toHaveAttribute('aria-expanded', 'false');
    await userEvent.click(b);
    const c = screen.getByRole('button', { name: /"c"/ });
    expect(c).toHaveAttribute('aria-expanded', 'false');
    await userEvent.click(c);
    expect(c).toHaveAttribute('aria-expanded', 'true');
    expect(screen.getByText('"d"')).toBeInTheDocument();
  });
});

function tx(
  i: number,
  t0: number,
  overrides: Partial<Transaction['markers']> & {
    fidelity?: 'exact' | 'degraded' | 'synthetic';
    source?: 'replica' | 'twin' | 'dressed_twin';
  } = {},
): Transaction {
  return {
    id: `tx${i}`,
    seq: i + 1,
    timestamp: new Date(t0 + i * 1000).toISOString(),
    summary: `GET /p${i} → 200`,
    request: null,
    response: null,
    referenceResponse: null,
    markers: {
      credential: overrides.credential ?? false,
      file: overrides.file ?? false,
      stage: overrides.stage ?? null,
    },
    event: {
      rshoney: {
        response: {
          source: overrides.source ?? 'replica',
          fidelity: overrides.fidelity ?? 'exact',
        },
      },
    } as Transaction['event'],
  };
}

describe('SessionTimeline', () => {
  const t0 = Date.UTC(2026, 11, 14, 10, 0, 0);

  it('places markers for credentials, files and stages and selects with the keyboard', async () => {
    const onSelect = vi.fn();
    const list = [
      tx(0, t0),
      tx(1, t0, { credential: true }),
      tx(2, t0, { stage: 'trigger', fidelity: 'degraded' }),
      tx(3, t0, { file: true, stage: 'payload', source: 'twin' }),
    ];
    render(<SessionTimeline transactions={list} selectedId="tx1" onSelect={onSelect} />);
    expect(screen.getByRole('button', { name: /^Credential: #2/ })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /^File: #4/ })).toBeInTheDocument();
    expect(screen.getAllByText('Payload delivery').length).toBeGreaterThan(0);
    const listbox = screen.getByRole('listbox', { name: 'Transactions' });
    expect(within(listbox).getByRole('option', { selected: true })).toHaveTextContent('#2');
    listbox.focus();
    await userEvent.keyboard('{ArrowDown}');
    expect(onSelect).toHaveBeenLastCalledWith('tx2');
    await userEvent.keyboard('{End}');
    expect(onSelect).toHaveBeenLastCalledWith('tx3');
    await userEvent.click(screen.getByRole('button', { name: /^#1 at/ }));
    expect(onSelect).toHaveBeenLastCalledWith('tx0');
  });

  it('switches to density buckets for long sessions', () => {
    const list = Array.from({ length: MAX_TICKS + 400 }, (_, i) => tx(i, t0));
    render(<SessionTimeline transactions={list} listHeight={200} />);
    expect(screen.getByText(/Density view: 1,000 transactions/)).toBeInTheDocument();
    expect(screen.getAllByRole('option').length).toBeLessThan(40);
  });
});

describe('TerminalReplay', () => {
  const events = [
    { t: 0, kind: 'o' as const, data: 'Welcome\r\n$ ' },
    { t: 1000, kind: 'i' as const, data: 'id\r' },
    { t: 1010, kind: 'o' as const, data: 'id\r\nuid=0(root)\r\n$ ' },
    { t: 60_000, kind: 'i' as const, data: 'uname -a\r' },
    { t: 60_010, kind: 'o' as const, data: 'uname -a\r\nLinux decoy\r\n$ ' },
  ];

  it('plays over time, compresses idle gaps and lists typed commands', async () => {
    vi.useFakeTimers();
    render(<TerminalReplay events={events} label="Shell" />);
    const screenEl = screen.getByRole('region', { name: /Shell/ });
    expect(screenEl).toHaveTextContent('Welcome');
    expect(screenEl).not.toHaveTextContent('uid=0');
    expect(screen.getByRole('list')).toHaveTextContent('id');
    expect(screen.getByRole('list')).toHaveTextContent('uname -a');
    fireEvent.click(screen.getByRole('button', { name: 'Play' }));
    act(() => {
      vi.advanceTimersByTime(1200);
    });
    expect(screenEl).toHaveTextContent('uid=0(root)');
    // Idle gap of 59 s is shortened to 2 s by default.
    act(() => {
      vi.advanceTimersByTime(2500);
    });
    expect(screenEl).toHaveTextContent('Linux decoy');
    expect(screen.getByRole('button', { name: 'Play' })).toBeInTheDocument();
  });

  it('seeks with the scrubber, the keyboard and the command list', () => {
    render(<TerminalReplay events={events} label="Shell" />);
    const screenEl = screen.getByRole('region', { name: /Shell/ });
    fireEvent.click(screen.getByRole('button', { name: /uname -a/ }));
    // Jumps to where the command starts (playback time of its first keystroke: 1010 + 2000 ms idle cap).
    expect(screen.getByRole('slider', { name: 'Playback position' })).toHaveValue('3010');
    expect(screenEl).not.toHaveTextContent('Linux decoy');
    fireEvent.keyDown(screenEl, { key: 'ArrowRight' });
    expect(screenEl).toHaveTextContent('Linux decoy');
    fireEvent.keyDown(screenEl, { key: 'Home' });
    expect(screenEl).not.toHaveTextContent('uid=0');
    fireEvent.change(screen.getByRole('slider', { name: 'Playback position' }), {
      target: { value: '1500' },
    });
    expect(screenEl).toHaveTextContent('uid=0(root)');
    fireEvent.click(screen.getByRole('checkbox', { name: 'Skip idle' }));
    expect(screen.getByRole('slider')).toHaveAttribute('max', '60010');
  });
});

describe('charts', () => {
  it('TimeSeriesChart folds extra series into Other and ships a legend and data table', () => {
    const series = Array.from({ length: 10 }, (_, i) => ({ key: `s${i}`, label: `Product ${i}` }));
    const points = [0, 1, 2].map((b) => ({
      t: Date.UTC(2026, 11, 14, b),
      values: Object.fromEntries(series.map((s, i) => [s.key, (i + 1) * (b + 1)])),
    }));
    render(
      <TimeSeriesChart
        title="Sessions by product"
        series={series}
        points={points}
        bucketMs={3_600_000}
      />,
    );
    const legend = screen.getByRole('list', { name: 'Legend' });
    expect(within(legend).getAllByRole('listitem')).toHaveLength(8);
    expect(legend).toHaveTextContent('Other');
    expect(legend).not.toHaveTextContent('Product 0');
    const table = screen.getByRole('table');
    expect(within(table).getAllByRole('row')).toHaveLength(4);
  });

  it('BarList prints every value and links', () => {
    render(
      <MemoryRouter>
        <BarList
          label="Top"
          items={[
            { key: 'a', label: 'CVE-A', value: 1200, to: '/x' },
            { key: 'b', label: 'CVE-B', value: 3 },
          ]}
        />
      </MemoryRouter>,
    );
    const items = within(screen.getByRole('list', { name: 'Top' })).getAllByRole('listitem');
    expect(items[0]).toHaveTextContent('1,200');
    expect(within(items[0] as HTMLElement).getByRole('link', { name: 'CVE-A' })).toHaveAttribute(
      'href',
      '/x',
    );
  });
});

describe('AttackMatrix', () => {
  it('computes logarithmic heat levels', () => {
    const th = heatThresholds(1000);
    expect(th[4]).toBe(1000);
    expect(heatLevel(0, th)).toBe(0);
    expect(heatLevel(1, th)).toBe(1);
    expect(heatLevel(1000, th)).toBe(5);
    expect(heatThresholds(0)).toEqual([0, 0, 0, 0, 0]);
  });

  it('shows observed techniques with counts and links, and can show the rest', async () => {
    const data = {
      tactics: [
        {
          id: 'TA0001',
          name: 'Initial Access',
          techniques: [
            { id: 'T1190', name: 'Exploit Public-Facing Application', count: 40 },
            { id: 'T1133', name: 'External Remote Services', count: 0 },
          ],
        },
        {
          id: 'TA0006',
          name: 'Credential Access',
          techniques: [{ id: 'T1110', name: 'Brute Force', count: 7 }],
        },
      ],
    };
    render(
      <MemoryRouter>
        <AttackMatrix data={data} techniqueHref={(id) => `/sessions?q=${id}`} />
      </MemoryRouter>,
    );
    expect(
      screen.getByRole('link', { name: /T1190 Exploit Public-Facing Application: 40 sessions/ }),
    ).toHaveAttribute('href', '/sessions?q=T1190');
    expect(screen.queryByText('External Remote Services')).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole('checkbox', { name: /Hide techniques not observed/ }));
    expect(screen.getByText('External Remote Services')).toBeInTheDocument();
  });
});

describe('EntityLink', () => {
  it('links every entity kind to its page and addresses to a search', () => {
    expect(linkFor('session', 'S-1')).toBe('/sessions/S-1');
    expect(linkFor('decoy', 'dcy-1')).toBe('/fleet/decoys/dcy-1');
    expect(linkFor('vulnerability', 'CVE-2024-3400')).toBe('/exploits/CVE-2024-3400');
    expect(linkFor('ip', '203.0.113.7')).toBe('/sessions?q=source.ip%3A203.0.113.7');
    render(
      <MemoryRouter>
        <EntityLink kind="artifact" id={'ab'.repeat(32)} />
        <EntityLink kind="actor" id="ACT-1" label="Copper Finch" />
      </MemoryRouter>,
    );
    expect(screen.getByRole('link', { name: 'Actor Copper Finch' })).toHaveAttribute(
      'href',
      '/actors/ACT-1',
    );
    expect(screen.getByRole('link', { name: /Artifact abab/ })).toHaveTextContent('…');
  });
});
