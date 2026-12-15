import React from 'react';
import {
  formatBytes,
  formatDuration,
  formatSpeed,
  uploadPercent,
  type UploadProgress,
} from '@/hooks/useUploadProgress';

interface UploadProgressPanelProps {
  progress: UploadProgress;
  cancelledMessage?: string;
}

const MESSAGES = {
  idle: '',
  sending: 'Uploading files…',
  processing: 'All files sent, the server is storing them…',
};

export const UploadProgressPanel: React.FC<UploadProgressPanelProps> = ({
  progress,
  cancelledMessage = 'Upload cancelled. Nothing was saved.',
}) => {
  const { phase, loaded, total, bytesPerSecond, secondsLeft } = progress;
  const percent = phase === 'processing' ? 100 : uploadPercent(loaded, total);
  const message = phase === 'cancelled' ? cancelledMessage : MESSAGES[phase];
  const showBar = phase === 'sending' || phase === 'processing';

  return (
    // sr-only, not hidden: the live region has to exist before its text changes to be announced.
    <div className={phase === 'idle' ? 'sr-only' : 'w-full'}>
      <div className="flex items-center justify-between gap-3 text-sm">
        <p
          role="status"
          aria-live="polite"
          className={phase === 'cancelled' ? 'font-semibold text-amber-300' : 'font-semibold text-theme-primary'}
        >
          {message}
        </p>
        {phase === 'sending' && <span className="font-mono font-bold tabular-nums text-theme-primary">{percent}%</span>}
      </div>
      {showBar && (
        <>
          <div
            role="progressbar"
            aria-label="Upload progress"
            aria-valuemin={0}
            aria-valuemax={100}
            aria-valuenow={percent}
            aria-valuetext={phase === 'processing' ? 'All files sent' : `${percent}%, ${formatBytes(loaded)} of ${formatBytes(total)}`}
            className="mt-2 h-1.5 overflow-hidden rounded-full border border-white/15 bg-violet-950/45"
          >
            <div
              className={`h-full bg-gradient-to-r from-violet-600 to-violet-400 transition-[width] duration-200 ${
                phase === 'processing' ? 'animate-pulse motion-reduce:animate-none' : ''
              }`}
              style={{ width: `${percent}%` }}
            />
          </div>
          {phase === 'sending' && (
            <div className="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[11.5px] tabular-nums text-white/60">
              <span>
                {formatBytes(loaded)} of {formatBytes(total)}
              </span>
              <span>{formatSpeed(bytesPerSecond)}</span>
              <span>{secondsLeft === null ? 'estimating time left' : `${formatDuration(secondsLeft)} left`}</span>
            </div>
          )}
        </>
      )}
    </div>
  );
};
