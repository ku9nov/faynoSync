import type { AppVersion } from '@/hooks/use-query/useAppsQuery';

// Mirrors updaters.NonInstallerPackages on the server: /apps/latest never serves these.
const NON_INSTALLER_PACKAGES = [
  'nupkg',
  'delta',
  'blockmap',
  'sig',
  'app.tar.gz',
  'appimage.tar.gz',
  'nsis.zip',
  'msi.zip',
];

export const LATEST_DOWNLOAD_DOCS_URL = 'https://faynosync.com/docs/api/info/fetch-latest-build';

export type LatestDownload = {
  channel: string;
  platform: string;
  arch: string;
  pkg: string;
  // What the link resolves to now; null while every version with this build is still rolling out.
  version: string | null;
  // A newer version that /apps/latest skips until its rollout reaches 100%.
  rollout: { version: string; percent: number } | null;
};

type LinkTarget = {
  apiURL: string;
  owner: string;
  appName: string;
  channel: string;
  platform?: string;
  arch?: string;
  pkg?: string;
};

export const latestDownloadURL = ({ apiURL, owner, appName, channel, platform, arch, pkg }: LinkTarget) => {
  const params = new URLSearchParams({ owner, app_name: appName, channel });
  if (platform) params.set('platform', platform);
  if (arch) params.set('arch', arch);
  if (pkg) params.set('package', pkg);
  return `${apiURL.replace(/\/+$/, '')}/apps/latest?${params.toString()}`;
};

// Expects versions newest first, as /search returns them.
export const collectLatestDownloads = (versions: AppVersion[]): LatestDownload[] => {
  const downloads = new Map<string, LatestDownload>();
  for (const v of versions) {
    if (!v.Published || !v.Channel) continue;
    const rollingOut = v.RolloutPercent != null && v.RolloutPercent < 100;
    for (const artifact of v.Artifacts || []) {
      const stored = (artifact.package || '').replace(/^\./, '');
      if (artifact.IsFeed || !artifact.platform || !artifact.arch) continue;
      if (NON_INSTALLER_PACKAGES.includes(stored.toLowerCase())) continue;
      const pkg = stored || 'no-extension';
      const key = [v.Channel, artifact.platform, artifact.arch, pkg].join('\n');
      let entry = downloads.get(key);
      if (!entry) {
        entry = { channel: v.Channel, platform: artifact.platform, arch: artifact.arch, pkg, version: null, rollout: null };
        downloads.set(key, entry);
      }
      if (entry.version) continue;
      if (!rollingOut) {
        entry.version = v.Version;
      } else if (!entry.rollout) {
        entry.rollout = { version: v.Version, percent: v.RolloutPercent ?? 0 };
      }
    }
  }
  return [...downloads.values()];
};

export const downloadsMarkdown = (downloads: LatestDownload[], target: Omit<LinkTarget, 'platform' | 'arch' | 'pkg'>) => {
  const rows = downloads.map(
    (d) => `| ${d.platform} | ${d.arch} | [${d.pkg.replace(/[\\|[\]]/g, '\\$&')}](${latestDownloadURL({ ...target, platform: d.platform, arch: d.arch, pkg: d.pkg })}) |`,
  );
  return ['| Platform | Architecture | Download |', '| --- | --- | --- |', ...rows].join('\n');
};
