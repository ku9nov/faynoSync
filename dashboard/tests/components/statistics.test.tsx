import { beforeEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import { HttpResponse } from 'msw';
import { server } from '../msw';
import { renderWithProviders } from '../render';
import { callsTo, db, lastCall, route, useFakeApi, version } from '../fakeApi';
import { pick } from '../helpers';
import { StatisticsPage } from '@/pages/StatisticsPage';

const telemetry = (overrides: Record<string, unknown> = {}) => ({
  date: '2026-03-01',
  admin: 'admin',
  summary: { total_requests: 12345, unique_clients: 100, clients_using_latest_version: 70, clients_outdated: 30, total_active_apps: 2 },
  daily_stats: [
    { date: '2026-02-28', total_requests: 100, unique_clients: 10, clients_using_latest_version: 5, clients_outdated: 5 },
    { date: '2026-03-01', total_requests: 200, unique_clients: 20, clients_using_latest_version: 10, clients_outdated: 10 },
  ],
  versions: {
    used_versions_count: 2,
    known_versions: ['1.0.0', '2.0.0'],
    usage: [
      { version: '1.0.0', client_count: 30 },
      { version: '2.0.0', client_count: 70 },
    ],
  },
  platforms: [{ platform: 'linux', client_count: 100 }],
  architectures: [{ arch: 'amd64', client_count: 100 }],
  channels: [{ channel: 'stable', client_count: 100 }],
  ...overrides,
});

let adoption: Record<string, { usage: { version: string; client_count: number }[]; unique: number }>;

beforeEach(() => {
  useFakeApi();
  vi.spyOn(console, 'warn').mockImplementation(() => {});
  adoption = {};
  server.use(
    route('get', '/telemetry', ({ request }) => {
      const params = new URL(request.url).searchParams;
      const app = params.get('apps');
      if (app && adoption[app]) {
        return HttpResponse.json(
          telemetry({
            summary: { total_requests: 0, unique_clients: adoption[app].unique, clients_using_latest_version: 0, clients_outdated: 0, total_active_apps: 1 },
            versions: { used_versions_count: 0, known_versions: [], usage: adoption[app].usage },
          }),
        );
      }
      return HttpResponse.json(telemetry());
    }),
  );
});

const renderPage = () => renderWithProviders(<StatisticsPage />, { route: '/statistics', path: '/statistics' });
const statValue = (title: string) => screen.getByText(title).parentElement?.nextElementSibling?.textContent;

describe('statistics page', () => {
  it('shows summary cards and version share', async () => {
    renderPage();
    expect(await screen.findByText('Total requests')).toBeInTheDocument();
    expect(statValue('Total requests')).toBe('12,345');
    expect(screen.getByText('12,345 requests in view')).toBeInTheDocument();
    expect(screen.getByText(/each client counts once/)).toBeInTheDocument();
    expect(statValue('Unique clients')).toBe('100');
    expect(statValue('Latest version users')).toBe('70');
    expect(statValue('Outdated clients')).toBe('30');
    expect(statValue('Active apps')).toBe('2');
    const table = within(screen.getByText('Version details').parentElement as HTMLElement);
    expect(table.getByText('70.0%')).toBeInTheDocument();
    expect(table.getByText('30.0%')).toBeInTheDocument();
  });

  it('lists unique clients per active app behind the info button', async () => {
    server.use(
      route('get', '/telemetry', () =>
        HttpResponse.json(
          telemetry({
            summary: {
              total_requests: 10,
              unique_clients: 3,
              clients_using_latest_version: 2,
              clients_outdated: 1,
              total_active_apps: 2,
              active_apps: [
                { app_name: 'beta-app', unique_clients: 1234 },
                { app_name: 'alpha-app', unique_clients: 0 },
              ],
            },
          }),
        ),
      ),
    );
    const { user } = renderPage();
    const button = await screen.findByRole('button', { name: 'Unique clients per active app' });
    await user.hover(button);
    const rows = within(screen.getByRole('tooltip')).getAllByText(/-app$/).map((name) => name.parentElement?.textContent);
    expect(rows).toEqual(['beta-app1,234', 'alpha-app0']);
    expect(statValue('Active apps')).toBe('2');
  });

  it('shows no active apps info when the server sends no list', async () => {
    renderPage();
    expect(await screen.findByText('Active apps')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Unique clients per active app' })).not.toBeInTheDocument();
    expect(screen.queryByRole('tooltip')).not.toBeInTheDocument();
  });

  it('asks for today by default and switches ranges', async () => {
    const { user } = renderPage();
    await screen.findByText('Total requests');
    const today = new Date().toISOString().split('T')[0];
    expect(lastCall('GET', '/telemetry').query.get('date')).toBe(today);
    expect(screen.getByRole('button', { name: 'Today' })).toHaveAttribute('aria-pressed', 'true');
    await user.click(screen.getByRole('button', { name: 'Last week' }));
    await waitFor(() => expect(lastCall('GET', '/telemetry').query.get('range')).toBe('week'));
    expect(screen.getByRole('button', { name: 'Last week' })).toHaveAttribute('aria-pressed', 'true');
    expect(screen.getByRole('button', { name: 'Today' })).toHaveAttribute('aria-pressed', 'false');
    await user.click(screen.getByRole('button', { name: 'Last month' }));
    await waitFor(() => expect(lastCall('GET', '/telemetry').query.get('range')).toBe('month'));
  });

  it('sends multi-select filters joined by commas and removes them', async () => {
    const { user } = renderPage();
    await screen.findByText('Total requests');
    await pick(user, 'Channels', 'stable');
    // The page stays mounted while the new numbers load, so the multi-select is still open for the next pick.
    await user.click(within(screen.getByRole('listbox', { name: 'Channels' })).getByRole('option', { name: 'nightly' }));
    await pick(user, 'Platforms', 'linux');
    await waitFor(() => {
      const q = callsTo('GET', '/telemetry').filter((c) => !c.query.has('apps')).pop()!.query;
      expect(q.get('channels')).toBe('stable,nightly');
      expect(q.get('platforms')).toBe('linux');
    });
    await user.click(screen.getByRole('button', { name: 'Remove stable' }));
    await waitFor(() => {
      const q = callsTo('GET', '/telemetry').filter((c) => !c.query.has('apps')).pop()!.query;
      expect(q.get('channels')).toBe('nightly');
    });
  });

  it('shows the empty state when telemetry has nothing', async () => {
    server.use(route('get', '/telemetry', () => HttpResponse.json(null)));
    renderPage();
    expect(await screen.findByText('No data available')).toBeInTheDocument();
  });

  it('asks for a custom date picked in the calendar', async () => {
    const { user } = renderPage();
    await screen.findByText('Total requests');
    await user.click(screen.getByRole('button', { name: 'Custom date' }));
    const first = document.querySelector('.react-datepicker__day--001:not(.react-datepicker__day--outside-month)') as HTMLElement;
    await user.click(first);
    const now = new Date();
    const expected = `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, '0')}-01`;
    const expectedLabel = new Date(now.getFullYear(), now.getMonth(), 1).toLocaleDateString();
    await waitFor(() => expect(lastCall('GET', '/telemetry').query.get('date')).toBe(expected));
    expect(lastCall('GET', '/telemetry').query.has('range')).toBe(false);
    expect(document.querySelector('.react-datepicker')).toBeNull();
    expect(screen.getByRole('button', { name: expectedLabel })).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Today' }));
    await waitFor(() => expect(lastCall('GET', '/telemetry').query.get('date')).toBe(new Date().toISOString().split('T')[0]));
    expect(screen.getByRole('button', { name: 'Custom date' })).toBeInTheDocument();
  });

  it('keeps the current period when the calendar is closed without a pick', async () => {
    const { user } = renderPage();
    await screen.findByText('Total requests');
    await user.click(screen.getByRole('button', { name: 'Last week' }));
    await waitFor(() => expect(lastCall('GET', '/telemetry').query.get('range')).toBe('week'));
    const before = callsTo('GET', '/telemetry').length;
    await user.click(screen.getByRole('button', { name: 'Custom date' }));
    expect(document.querySelector('.react-datepicker')).not.toBeNull();
    await user.click(screen.getByRole('button', { name: 'Custom date' }));
    expect(document.querySelector('.react-datepicker')).toBeNull();
    expect(screen.getByRole('button', { name: 'Last week' })).toHaveAttribute('aria-pressed', 'true');
    expect(callsTo('GET', '/telemetry').length).toBe(before);
  });

  it('says why when telemetry is disabled on the server', async () => {
    server.use(route('get', '/telemetry', () => HttpResponse.json({ error: 'Telemetry is not enabled on this instance' }, { status: 403 })));
    renderPage();
    expect(await screen.findByText('Statistics unavailable')).toBeInTheDocument();
    expect(screen.getByText('Telemetry is not enabled on this instance')).toBeInTheDocument();
    expect(callsTo('GET', '/telemetry').filter((c) => !c.query.has('apps'))).toHaveLength(1);
  });

  const zeroDay = (date: string) => ({ date, total_requests: 0, unique_clients: 0, clients_using_latest_version: 0, clients_outdated: 0 });

  it.each([
    ['no days', []],
    ['zero-filled days', [zeroDay('2026-01-01'), zeroDay('2026-01-02')]],
  ])('shows one empty panel for a period without telemetry (%s)', async (_, dailyStats) => {
    server.use(
      route('get', '/telemetry', () =>
        HttpResponse.json(
          telemetry({
            summary: { total_requests: 0, unique_clients: 0, clients_using_latest_version: 0, clients_outdated: 0, total_active_apps: 0 },
            daily_stats: dailyStats,
            versions: { used_versions_count: 0, known_versions: null, usage: null },
            platforms: null,
            architectures: null,
            channels: null,
          }),
        ),
      ),
    );
    renderPage();
    expect(await screen.findByText('No telemetry for this period')).toBeInTheDocument();
    expect(screen.queryByText('No data available for this section')).toBeNull();
    expect(screen.queryByText('Version details')).toBeNull();
  });

  it('refetches on "Update data"', async () => {
    const { user } = renderPage();
    await screen.findByText('Total requests');
    const before = callsTo('GET', '/telemetry').filter((c) => !c.query.has('apps')).length;
    await user.click(screen.getByRole('button', { name: 'Update data' }));
    await waitFor(() => expect(callsTo('GET', '/telemetry').filter((c) => !c.query.has('apps')).length).toBe(before + 1));
  });

  it('shows a single-day snapshot instead of a one-point chart', async () => {
    server.use(
      route('get', '/telemetry', () =>
        HttpResponse.json(telemetry({ daily_stats: [{ date: '2026-03-01', total_requests: 4321, unique_clients: 77, clients_using_latest_version: 1, clients_outdated: 1 }] })),
      ),
    );
    renderPage();
    expect((await screen.findAllByText('Single day snapshot')).length).toBe(4);
    expect(screen.getByText('4,321')).toBeInTheDocument();
    expect(screen.queryByText(/each client counts once/)).toBeNull();
    expect(screen.getByText('77')).toBeInTheDocument();
  });

  it('marks sections without data', async () => {
    server.use(route('get', '/telemetry', () => HttpResponse.json(telemetry({ daily_stats: [], platforms: [], architectures: [], channels: [] }))));
    renderPage();
    await screen.findByText('Total requests');
    expect(screen.getAllByText('No data available for this section').length).toBeGreaterThanOrEqual(2);
  });

  it('measures rollout adoption against the eligible pool', async () => {
    db.versions = [
      version('a', { Version: '1.5.0', Channel: 'stable' }),
      version('b', { Version: '2.0.0', Channel: 'stable', RolloutPercent: 25 }),
    ];
    adoption.alpha = {
      unique: 100,
      usage: [
        { version: '1.0.0', client_count: 60 },
        { version: '1.5.0', client_count: 20 },
        { version: '2.0.0', client_count: 20 },
      ],
    };
    renderPage();
    expect(await screen.findByText('Rollout health')).toBeInTheDocument();
    const rowEl = (await screen.findByText('v2.0.0')).closest('div[class*="p-4"]') as HTMLElement;
    const row = within(rowEl);
    expect(row.getByText('alpha')).toBeInTheDocument();
    expect(row.getByText('25%')).toBeInTheDocument();
    expect(row.getByText('50.0%')).toBeInTheDocument();
    expect(row.getByText('20 of 40 eligible clients on this version or newer.')).toBeInTheDocument();
    expect(row.getByTitle('Target 25%')).toHaveStyle({ left: '25%' });
  });

  it('marks a rollout version nobody runs yet', async () => {
    db.versions = [version('b', { Version: '3.0.0', Channel: 'stable', RolloutPercent: 10 })];
    adoption.alpha = { unique: 50, usage: [{ version: '2.0.0', client_count: 50 }] };
    renderPage();
    const rowEl = (await screen.findByText('v3.0.0')).closest('div[class*="p-4"]') as HTMLElement;
    expect(within(rowEl).getByText('—')).toBeInTheDocument();
    expect(within(rowEl).getByText('No telemetry for this version in the selected period.')).toBeInTheDocument();
  });

  it('hides fully rolled out versions and idle apps', async () => {
    db.versions = [version('a', { Version: '2.0.0', RolloutPercent: 100 }), version('b', { Version: '2.1.0', RolloutPercent: 50 })];
    adoption.alpha = { unique: 0, usage: [] };
    renderPage();
    await screen.findByText('Total requests');
    await waitFor(() => expect(callsTo('GET', '/telemetry').some((c) => c.query.get('apps') === 'alpha')).toBe(true));
    expect(screen.queryByText('Rollout health')).toBeNull();
    expect(screen.queryByText('v2.0.0')).toBeNull();
  });
});
