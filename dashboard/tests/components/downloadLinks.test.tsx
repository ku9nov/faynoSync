import { beforeEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import { renderWithProviders } from '../render';
import { callsTo, db, useFakeApi, version } from '../fakeApi';
import { HomePage } from '@/pages/HomePage';

const renderApp = (name = 'alpha') =>
  renderWithProviders(<HomePage />, { route: `/applications/${name}`, path: '/applications/:appName' });

const art = (platform: string, arch: string, pkg: string) => ({
  ID: `${platform}-${arch}-${pkg}`,
  link: `https://cdn.example.com/${platform}-${arch}${pkg}`,
  platform,
  arch,
  package: pkg,
});

const LATEST = 'http://localhost:3000/apps/latest?owner=admin&app_name=alpha';

const openModal = async (name = 'alpha') => {
  const rendered = renderApp(name);
  await screen.findByRole('button', { name: 'Download links' });
  await rendered.user.click(screen.getByRole('button', { name: 'Download links' }));
  const dialog = screen.getByRole('heading', { name: 'Download links' }).closest('div')!.parentElement as HTMLElement;
  const writeText = vi.spyOn(navigator.clipboard, 'writeText');
  return { ...rendered, dialog, writeText };
};

beforeEach(() => {
  useFakeApi();
  Object.defineProperty(window, 'isSecureContext', { value: true, configurable: true });
  db.versions = [
    version('3', { Version: '1.3.0', RolloutPercent: 60, Artifacts: [art('darwin', 'arm64', '.dmg')] }),
    version('2', {
      Version: '1.2.0',
      Artifacts: [art('darwin', 'arm64', '.dmg'), art('linux', 'amd64', '.deb'), art('linux', 'amd64', '.blockmap')],
    }),
    version('1', { Version: '1.1.0', Channel: 'nightly', Artifacts: [art('linux', 'amd64', '.deb')] }),
  ];
});

describe('download links', () => {
  it('lists the latest link of every build per channel', async () => {
    const { user, dialog, writeText } = await openModal();
    expect(await within(dialog).findByRole('tab', { name: 'stable', selected: true })).toBeInTheDocument();
    expect(within(dialog).getByRole('tab', { name: 'nightly' })).toBeInTheDocument();
    expect(callsTo('GET', '/search').filter((c) => c.query.get('published') === 'true')).toHaveLength(1);

    const darwin = within(dialog).getByRole('region', { name: 'darwin' });
    expect(within(darwin).getByText('now 1.2.0')).toBeInTheDocument();
    expect(within(darwin).getByText('1.3.0 is rolling out (60%); the link moves to it at 100%.')).toBeInTheDocument();
    const linux = within(dialog).getByRole('region', { name: 'linux' });
    expect(within(linux).getByText('deb')).toBeInTheDocument();
    expect(within(linux).queryByText('blockmap')).toBeNull();

    await user.click(within(dialog).getByRole('button', { name: 'Copy darwin arm64 dmg link' }));
    expect(await screen.findByText('Link copied to clipboard')).toBeInTheDocument();
    expect(writeText).toHaveBeenLastCalledWith(`${LATEST}&channel=stable&platform=darwin&arch=arm64&package=dmg`);

    await user.click(within(dialog).getByRole('button', { name: 'Copy stable channel link' }));
    await waitFor(() => expect(writeText).toHaveBeenLastCalledWith(`${LATEST}&channel=stable`));

    await user.click(within(dialog).getByRole('tab', { name: 'nightly' }));
    expect(within(dialog).queryByRole('region', { name: 'darwin' })).toBeNull();
    expect(within(dialog).getByText('now 1.1.0')).toBeInTheDocument();
  });

  it('copies the channel as a Markdown table', async () => {
    const { user, dialog, writeText } = await openModal();
    await user.click(await within(dialog).findByRole('button', { name: 'Copy as Markdown' }));
    expect(await screen.findByText('Markdown table copied to clipboard')).toBeInTheDocument();
    expect(writeText).toHaveBeenLastCalledWith(
      [
        '| Platform | Architecture | Download |',
        '| --- | --- | --- |',
        `| darwin | arm64 | [dmg](${LATEST}&channel=stable&platform=darwin&arch=arm64&package=dmg) |`,
        `| linux | amd64 | [deb](${LATEST}&channel=stable&platform=linux&arch=amd64&package=deb) |`,
      ].join('\n'),
    );
  });

  it("links a team user's builds to the owning admin", async () => {
    db.user = { id: 'u-2', username: 'dev', is_admin: false, owner: 'admin' };
    const { user, dialog, writeText } = await openModal();
    await user.click(await within(dialog).findByRole('button', { name: 'Copy linux amd64 deb link' }));
    await waitFor(() =>
      expect(writeText).toHaveBeenLastCalledWith(`${LATEST}&channel=stable&platform=linux&arch=amd64&package=deb`),
    );
  });

  it('loads every published version when they do not fit one page', async () => {
    db.versions = Array.from({ length: 101 }, (_, i) =>
      version(String(200 - i), { Artifacts: [art(i === 100 ? 'windows' : 'linux', 'amd64', i === 100 ? '.exe' : '.deb')] }),
    );
    const { dialog } = await openModal();
    expect(await within(dialog).findByRole('region', { name: 'windows' })).toBeInTheDocument();
    expect(within(dialog).getByText('now 1.0.200')).toBeInTheDocument();
    expect(callsTo('GET', '/search').map((c) => c.query.get('limit')).slice(-2)).toEqual(['100', '101']);
  });

  it('warns that a strict private app needs a download token', async () => {
    db.versions = [version('1', { AppName: 'beta', Artifacts: [art('linux', 'amd64', '.deb')] })];
    const { dialog } = await openModal('beta');
    expect(await within(dialog).findByText('now 1.0.1')).toBeInTheDocument();
    expect(within(dialog).getByText(/Private app in strict mode/)).toBeInTheDocument();
    expect(within(dialog).queryByRole('button', { name: 'Copy as Markdown' })).toBeNull();
  });

  it('shows links of an unlisted private app without the warning', async () => {
    db.apps = db.apps.map((a) => (a.AppName === 'beta' ? { ...a, DownloadMode: 'unlisted' } : a));
    db.versions = [version('1', { AppName: 'beta', Artifacts: [art('linux', 'amd64', '.deb')] })];
    const { dialog } = await openModal('beta');
    expect(await within(dialog).findByRole('button', { name: 'Copy as Markdown' })).toBeInTheDocument();
    expect(within(dialog).queryByText(/Private app in strict mode/)).toBeNull();
  });

  it('explains that nothing is published yet', async () => {
    db.versions = [version('1', { Published: false })];
    const { user, dialog } = await openModal();
    expect(await within(dialog).findByText('No published installers yet. Publish a version to get its links.')).toBeInTheDocument();
    const closeButtons = within(dialog).getAllByRole('button', { name: 'Close' });
    await user.click(closeButtons[closeButtons.length - 1]);
    expect(screen.queryByRole('heading', { name: 'Download links' })).toBeNull();
  });
});
