import React, { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import axiosInstance from '@/config/axios';
import { env } from '@/config/env';
import type { AppVersion, PaginatedResponse } from '@/hooks/use-query/useAppsQuery';
import { useChannelQuery } from '@/hooks/use-query/useChannelQuery';
import { useUsersQuery } from '@/hooks/use-query/useUsersQuery';
import { useToast } from '@/hooks/useToast';
import { BaseModal } from '@/components/common/BaseModal';
import { copyToClipboard } from '@/utils/clipboard';
import { getPlatformIcon } from '@/utils/platformIcon';
import {
  collectLatestDownloads,
  downloadsMarkdown,
  LATEST_DOWNLOAD_DOCS_URL,
  latestDownloadURL,
} from '@/utils/latestDownloadLinks';
import {
  BTN_GHOST,
  BTN_PRIMARY,
  NOTE_WARNING,
  ROW,
  ROW_META,
  SECTION_LABEL,
  SEGMENTED_GROUP,
  segmentedButton,
} from '@/components/common/ui';

const HINT = 'text-xs text-white/60 leading-relaxed';
const COPY_BUTTON = 'shrink-0 rounded-md px-2 py-1.5 text-white/70 transition-colors hover:bg-white/10 hover:text-theme-primary';
const FIRST_PAGE = 100;

// One page of every published version in /search order (newest first), so no version is lost
// between pages that sort versions of different channels as equal.
const fetchPublishedVersions = async (appName: string): Promise<AppVersion[]> => {
  const load = async (limit: number) => {
    const params = new URLSearchParams({ app_name: appName, published: 'true', page: '1', limit: String(limit) });
    const response = await axiosInstance.get<PaginatedResponse<AppVersion>>(`/search?${params.toString()}`);
    return response.data;
  };
  const first = await load(FIRST_PAGE);
  const items = first.items || [];
  if (first.total <= items.length) return items;
  return (await load(first.total)).items || [];
};

interface DownloadLinksModalProps {
  appName: string;
  isStrict: boolean;
  onClose: () => void;
}

export const DownloadLinksModal: React.FC<DownloadLinksModalProps> = ({ appName, isStrict, onClose }) => {
  const { data: user, isLoading: isUserLoading, isError: isUserError } = useUsersQuery();
  const { channels } = useChannelQuery();
  const { toastSuccess, toastError } = useToast();
  const [selectedChannel, setSelectedChannel] = useState('');
  const { data: versions, isLoading, isError } = useQuery({
    queryKey: ['downloadLinks', appName],
    queryFn: () => fetchPublishedVersions(appName),
  });

  const owner = user?.owner || user?.username || '';
  const target = { apiURL: env.API_URL || '', owner, appName };
  const downloads = collectLatestDownloads(versions || []);
  const channelOrder = channels.map((c) => c.ChannelName);
  const rank = (name: string) => {
    const index = channelOrder.indexOf(name);
    return index === -1 ? channelOrder.length : index;
  };
  const downloadChannels = [...new Set(downloads.map((d) => d.channel))].sort(
    (a, b) => rank(a) - rank(b) || a.localeCompare(b),
  );
  const channel = downloadChannels.includes(selectedChannel) ? selectedChannel : downloadChannels[0] || '';
  const channelDownloads = downloads
    .filter((d) => d.channel === channel)
    .sort((a, b) => a.platform.localeCompare(b.platform) || a.arch.localeCompare(b.arch) || a.pkg.localeCompare(b.pkg));
  const platforms = [...new Set(channelDownloads.map((d) => d.platform))];

  const copy = async (text: string, what: string) => {
    if (await copyToClipboard(text)) {
      toastSuccess(`${what} copied to clipboard`);
    } else {
      toastError(`Failed to copy ${what.toLowerCase()}`);
    }
  };

  const channelURL = latestDownloadURL({ ...target, channel });

  return (
    <BaseModal title="Download links" onClose={onClose} className="w-[820px] max-w-[95vw] max-h-[85vh] overflow-y-auto">
      <p className={`${HINT} mb-4`}>
        Permanent links to the newest published installers of{' '}
        <span className="font-semibold text-white/85">{appName}</span>. Each link redirects to the latest version
        built for its channel, platform, architecture and package, so it stays the same across releases. Versions in
        a staged rollout are skipped until they reach 100%.
      </p>

      {isStrict && (
        <div className={`${NOTE_WARNING} mb-4`}>
          <i className="fas fa-lock"></i>
          <span>
            Private app in strict mode: requests need the channel's <code>X-Download-Token</code> header or a JWT, so
            these links do not open in a browser. They redirect to <code>/download</code>, which needs the same header,
            and then to a signed storage URL: do not send the token there.
          </span>
        </div>
      )}

      {isLoading || isUserLoading ? (
        <p className="py-6 text-center text-sm text-white/70">Loading versions...</p>
      ) : isError ? (
        <p className="py-6 text-center text-sm text-red-300">Failed to load versions</p>
      ) : isUserError || !owner ? (
        // Every link names the owner: without it none would resolve.
        <p className="py-6 text-center text-sm text-red-300">Failed to load the account the links belong to</p>
      ) : downloadChannels.length === 0 ? (
        <div className="rounded-lg border border-dashed border-white/25 px-4 py-6 text-center text-sm text-white/70">
          No published installers yet. Publish a version to get its links.
        </div>
      ) : (
        <>
          <div className={`${SEGMENTED_GROUP} mb-4`} role="tablist" aria-label="Channel">
            {downloadChannels.map((name, index) => (
              <button
                key={name}
                type="button"
                role="tab"
                aria-selected={name === channel}
                onClick={() => setSelectedChannel(name)}
                className={segmentedButton(name === channel, index > 0)}
              >
                {name}
              </button>
            ))}
          </div>

          <div className={`${ROW} mb-2`}>
            <div className="min-w-0 flex-1">
              <p className="text-sm font-semibold text-theme-primary">Every build of {channel}</p>
              <p className="truncate font-mono text-[11.5px] text-white/60" title={channelURL}>
                {channelURL}
              </p>
              <p className="text-xs text-white/50">
                JSON with the newest version&apos;s builds for each platform and architecture; with a single build it
                redirects to it.
              </p>
            </div>
            <button
              type="button"
              onClick={() => copy(channelURL, 'Link')}
              className={COPY_BUTTON}
              aria-label={`Copy ${channel} channel link`}
            >
              <i className="fas fa-copy"></i>
            </button>
          </div>

          {platforms.map((platform) => (
            <section key={platform} aria-label={platform}>
              <h3 className={`${SECTION_LABEL} mt-4 mb-2`}>
                <i className={getPlatformIcon(platform)}></i>
                {platform}
              </h3>
              <div className="flex flex-col gap-2">
                {channelDownloads
                  .filter((d) => d.platform === platform)
                  .map((d) => {
                    const url = latestDownloadURL({ ...target, channel, platform, arch: d.arch, pkg: d.pkg });
                    return (
                      <div key={`${d.arch}-${d.pkg}`} className={ROW}>
                        <div className="min-w-0 flex-1">
                          <div className="flex flex-wrap items-center gap-2 text-sm">
                            <span className="font-semibold text-theme-primary">{d.arch}</span>
                            <span className="rounded bg-white/10 px-1.5 py-0.5 font-mono text-xs text-white/85">{d.pkg}</span>
                            <span className={ROW_META}>{d.version ? `now ${d.version}` : 'no version at 100% yet'}</span>
                          </div>
                          <p className="truncate font-mono text-[11.5px] text-white/60" title={url}>
                            {url}
                          </p>
                          {d.rollout && (
                            <p className="text-xs text-amber-300">
                              {d.rollout.version} is rolling out ({d.rollout.percent}%); the link moves to it at 100%.
                            </p>
                          )}
                        </div>
                        <button
                          type="button"
                          onClick={() => copy(url, 'Link')}
                          className={COPY_BUTTON}
                          aria-label={`Copy ${platform} ${d.arch} ${d.pkg} link`}
                        >
                          <i className="fas fa-copy"></i>
                        </button>
                      </div>
                    );
                  })}
              </div>
            </section>
          ))}
        </>
      )}

      <div className="mt-6 flex flex-wrap items-center justify-between gap-4">
        <a
          href={LATEST_DOWNLOAD_DOCS_URL}
          target="_blank"
          rel="noopener noreferrer"
          className="text-sm text-white/80 underline hover:text-theme-primary"
        >
          Latest build documentation
        </a>
        <div className="flex gap-2">
          {!isStrict && owner && channelDownloads.length > 0 && (
            <button
              type="button"
              onClick={() => copy(downloadsMarkdown(channelDownloads, { ...target, channel }), 'Markdown table')}
              className={`${BTN_PRIMARY} flex items-center gap-2`}
            >
              <i className="fab fa-markdown"></i>
              Copy as Markdown
            </button>
          )}
          <button type="button" onClick={onClose} className={BTN_GHOST}>
            Close
          </button>
        </div>
      </div>
    </BaseModal>
  );
};
