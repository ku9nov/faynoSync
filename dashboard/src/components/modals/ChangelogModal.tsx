import React from 'react';
import { ChangelogEntry } from '@/hooks/use-query/useAppsQuery';
import ReactMarkdown from 'react-markdown';
import { useBackdropClose } from '@/hooks/useBackdropClose';
import { BTN_GHOST, MARKDOWN_PREVIEW, MODAL_SURFACE, MODAL_TITLE } from '@/components/common/ui';

interface ChangelogModalProps {
  appName: string;
  version: string;
  changelog: ChangelogEntry[];
  onClose: () => void;
}

export const ChangelogModal: React.FC<ChangelogModalProps> = ({
  appName,
  version,
  changelog,
  onClose,
}) => {
  const currentVersionChangelog = changelog.find(entry => entry.Version === version);
  const backdropProps = useBackdropClose(onClose);

  return (
    <div
      className="fixed inset-0 bg-black/60 flex items-start sm:items-center justify-center z-[11000] p-4 overflow-y-auto"
      {...backdropProps}
    >
      <div className={`${MODAL_SURFACE} w-full max-w-[800px] max-h-[calc(100vh-2rem)] flex flex-col my-auto`}>
        <h2 id={backdropProps['aria-labelledby']} className={`${MODAL_TITLE} mb-1`}>Changelog</h2>
        <p className="mb-4 text-sm text-white/70">
          {appName} v{version}
          {currentVersionChangelog && (
            <> · {new Date(currentVersionChangelog.Date).toLocaleDateString('en-GB', { day: 'numeric', month: 'long', year: 'numeric' })}</>
          )}
        </p>
        <div className="mb-4 min-h-0 overflow-y-auto">
          {currentVersionChangelog ? (
            <div className={MARKDOWN_PREVIEW}>
              <ReactMarkdown>{currentVersionChangelog.Changes || 'No changes description'}</ReactMarkdown>
            </div>
          ) : (
            <p className="text-sm text-white/60">No changelog information available for this version</p>
          )}
        </div>
        <div className="flex justify-end">
          <button onClick={onClose} className={BTN_GHOST}>
            Close
          </button>
        </div>
      </div>
    </div>
  );
};
