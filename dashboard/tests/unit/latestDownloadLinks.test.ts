import { describe, expect, it } from 'vitest';
import type { AppVersion, Artifact } from '@/hooks/use-query/useAppsQuery';
import { collectLatestDownloads, downloadsMarkdown, latestDownloadURL } from '@/utils/latestDownloadLinks';

const artifact = (platform: string, arch: string, pkg: string, extra: Partial<Artifact> = {}): Artifact => ({
  ID: `${platform}-${arch}-${pkg}`,
  link: `https://cdn.example.com/${platform}/${arch}/app${pkg}`,
  platform,
  arch,
  package: pkg,
  ...extra,
});

const version = (v: string, artifacts: Artifact[], extra: Partial<AppVersion> = {}): AppVersion => ({
  ID: v,
  AppName: 'app',
  Version: v,
  Channel: 'stable',
  Published: true,
  Critical: false,
  Intermediate: false,
  Artifacts: artifacts,
  Changelog: [],
  Updated_at: '',
  ...extra,
});

const target = { apiURL: 'https://api.example.com/', owner: 'admin', appName: 'my app' };

describe('latestDownloadURL', () => {
  it('builds a permanent /apps/latest link', () => {
    expect(latestDownloadURL({ ...target, channel: 'stable', platform: 'darwin', arch: 'arm64', pkg: 'dmg' })).toBe(
      'https://api.example.com/apps/latest?owner=admin&app_name=my+app&channel=stable&platform=darwin&arch=arm64&package=dmg',
    );
  });

  it('leaves out the build filters for a channel link', () => {
    expect(latestDownloadURL({ ...target, apiURL: '', channel: 'beta' })).toBe(
      '/apps/latest?owner=admin&app_name=my+app&channel=beta',
    );
  });
});

describe('collectLatestDownloads', () => {
  it('takes the newest version per channel, platform, arch and package', () => {
    const downloads = collectLatestDownloads([
      version('2.0.0', [artifact('darwin', 'arm64', '.dmg')]),
      version('1.9.0', [artifact('darwin', 'arm64', '.dmg'), artifact('linux', 'amd64', '.deb')]),
      version('1.9.0', [artifact('darwin', 'arm64', '.dmg')], { ID: 'beta', Channel: 'beta' }),
    ]);
    expect(downloads).toEqual([
      { channel: 'stable', platform: 'darwin', arch: 'arm64', pkg: 'dmg', version: '2.0.0', rollout: null },
      { channel: 'stable', platform: 'linux', arch: 'amd64', pkg: 'deb', version: '1.9.0', rollout: null },
      { channel: 'beta', platform: 'darwin', arch: 'arm64', pkg: 'dmg', version: '1.9.0', rollout: null },
    ]);
  });

  it('skips what /apps/latest never serves', () => {
    const downloads = collectLatestDownloads([
      version('1.0.0', [
        artifact('windows', 'amd64', '.exe'),
        artifact('windows', 'amd64', '.nupkg'),
        artifact('windows', 'amd64', '.Blockmap'),
        artifact('linux', 'amd64', '.AppImage.tar.gz'),
        artifact('linux', 'amd64', '.yml', { IsFeed: true }),
        artifact('', 'amd64', '.zip'),
      ]),
      version('1.1.0', [artifact('linux', 'amd64', '.rpm')], { Published: false }),
      version('1.2.0', [artifact('linux', 'amd64', '.tar')], { Channel: '' }),
    ]);
    expect(downloads.map((d) => `${d.platform}/${d.pkg}`)).toEqual(['windows/exe']);
  });

  it('keeps the package case and names a file without extension', () => {
    const downloads = collectLatestDownloads([
      version('1.0.0', [artifact('linux', 'amd64', '.AppImage'), artifact('linux', 'arm64', '')]),
    ]);
    expect(downloads.map((d) => d.pkg)).toEqual(['AppImage', 'no-extension']);
  });

  it('notes a newer version that is still rolling out', () => {
    const downloads = collectLatestDownloads([
      version('1.4.0', [artifact('darwin', 'arm64', '.dmg')], { RolloutPercent: 25 }),
      version('1.3.0', [artifact('darwin', 'arm64', '.dmg')], { RolloutPercent: 60 }),
      version('1.2.0', [artifact('darwin', 'arm64', '.dmg')], { RolloutPercent: 100 }),
      version('1.1.0', [artifact('linux', 'amd64', '.deb')], { RolloutPercent: null }),
      version('1.0.0', [artifact('darwin', 'arm64', '.dmg')], { RolloutPercent: 10 }),
    ]);
    expect(downloads).toEqual([
      { channel: 'stable', platform: 'darwin', arch: 'arm64', pkg: 'dmg', version: '1.2.0', rollout: { version: '1.4.0', percent: 25 } },
      { channel: 'stable', platform: 'linux', arch: 'amd64', pkg: 'deb', version: '1.1.0', rollout: null },
    ]);
  });

  it('lists a build that only exists in a rollout without a version', () => {
    const [download] = collectLatestDownloads([version('1.0.0', [artifact('darwin', 'arm64', '.dmg')], { RolloutPercent: 0 })]);
    expect(download.version).toBeNull();
    expect(download.rollout).toEqual({ version: '1.0.0', percent: 0 });
  });
});

describe('downloadsMarkdown', () => {
  it('renders one table row per build', () => {
    const markdown = downloadsMarkdown(
      collectLatestDownloads([version('1.0.0', [artifact('darwin', 'arm64', '.dmg'), artifact('linux', 'amd64', '.deb')])]),
      { ...target, channel: 'stable' },
    );
    expect(markdown).toBe(
      [
        '| Platform | Architecture | Download |',
        '| --- | --- | --- |',
        '| darwin | arm64 | [dmg](https://api.example.com/apps/latest?owner=admin&app_name=my+app&channel=stable&platform=darwin&arch=arm64&package=dmg) |',
        '| linux | amd64 | [deb](https://api.example.com/apps/latest?owner=admin&app_name=my+app&channel=stable&platform=linux&arch=amd64&package=deb) |',
      ].join('\n'),
    );
  });

  it('escapes a pipe in the package so the row keeps its cells', () => {
    const markdown = downloadsMarkdown(collectLatestDownloads([version('1.0.0', [artifact('linux', 'amd64', '.foo|bar')])]), {
      ...target,
      channel: 'stable',
    });
    expect(markdown.split('\n')[2]).toBe(
      '| linux | amd64 | [foo\\|bar](https://api.example.com/apps/latest?owner=admin&app_name=my+app&channel=stable&platform=linux&arch=amd64&package=foo%7Cbar) |',
    );
  });

  it('escapes brackets so the package stays the link text', () => {
    const markdown = downloadsMarkdown(collectLatestDownloads([version('1.0.0', [artifact('linux', 'amd64', '.foo]bar')])]), {
      ...target,
      channel: 'stable',
    });
    expect(markdown.split('\n')[2]).toBe(
      '| linux | amd64 | [foo\\]bar](https://api.example.com/apps/latest?owner=admin&app_name=my+app&channel=stable&platform=linux&arch=amd64&package=foo%5Dbar) |',
    );
  });

  it('escapes a backslash so it cannot unescape the pipe after it', () => {
    const markdown = downloadsMarkdown(collectLatestDownloads([version('1.0.0', [artifact('linux', 'amd64', '.a\\|b')])]), {
      ...target,
      channel: 'stable',
    });
    expect(markdown.split('\n')[2]).toBe(
      '| linux | amd64 | [a\\\\\\|b](https://api.example.com/apps/latest?owner=admin&app_name=my+app&channel=stable&platform=linux&arch=amd64&package=a%5C%7Cb) |',
    );
  });
});
