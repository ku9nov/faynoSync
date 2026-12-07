import { useCallback, useEffect, useRef, useState } from 'react';
import axios, { type AxiosProgressEvent, type AxiosRequestConfig } from 'axios';

export type UploadRequestOptions = Pick<AxiosRequestConfig, 'signal' | 'onUploadProgress'>;

// processing: every byte left the browser and the server is storing the files. The server
// writes to S3 and Mongo under the request's context, so a disconnect now can stop it
// halfway; nothing may abort the request from this point on.
export type UploadPhase = 'idle' | 'sending' | 'processing' | 'cancelled';

export interface UploadProgress {
  phase: UploadPhase;
  loaded: number;
  total: number;
  bytesPerSecond: number | null;
  secondsLeft: number | null;
}

export interface ProgressSample {
  time: number;
  loaded: number;
}

const RATE_WINDOW_MS = 5000;
const MIN_RATE_SPAN_MS = 1000;
const BYTE_UNITS = ['B', 'KB', 'MB', 'GB', 'TB'];

const IDLE: UploadProgress = { phase: 'idle', loaded: 0, total: 0, bytesPerSecond: null, secondsLeft: null };

export const addSample = (samples: ProgressSample[], sample: ProgressSample): ProgressSample[] => [
  ...samples.filter((s) => sample.time - s.time <= RATE_WINDOW_MS),
  sample,
];

export const transferRate = (samples: ProgressSample[]): number | null => {
  if (samples.length < 2) return null;
  const first = samples[0];
  const last = samples[samples.length - 1];
  const span = last.time - first.time;
  if (span < MIN_RATE_SPAN_MS) return null;
  return Math.max(0, ((last.loaded - first.loaded) / span) * 1000);
};

export const timeLeft = (loaded: number, total: number, bytesPerSecond: number | null): number | null =>
  bytesPerSecond ? Math.max(0, (total - loaded) / bytesPerSecond) : null;

export const uploadPercent = (loaded: number, total: number): number =>
  total > 0 ? Math.min(100, Math.max(0, Math.floor((loaded / total) * 100))) : 0;

export const formatBytes = (bytes: number): string => {
  if (bytes < 1024) return `${Math.max(0, Math.floor(bytes))} B`;
  const i = Math.min(BYTE_UNITS.length - 1, Math.floor(Math.log(bytes) / Math.log(1024)));
  return `${(bytes / Math.pow(1024, i)).toFixed(1)} ${BYTE_UNITS[i]}`;
};

export const formatSpeed = (bytesPerSecond: number | null): string =>
  bytesPerSecond === null ? '—' : `${formatBytes(bytesPerSecond)}/s`;

export const formatDuration = (seconds: number | null): string => {
  if (seconds === null) return '—';
  const total = Math.ceil(seconds);
  if (total < 60) return `${total}s`;
  const pad = (n: number) => String(n).padStart(2, '0');
  if (total < 3600) return `${Math.floor(total / 60)}m ${pad(total % 60)}s`;
  return `${Math.floor(total / 3600)}h ${pad(Math.floor((total % 3600) / 60))}m`;
};

export const isUploadCancelled = (error: unknown): boolean => axios.isCancel(error);

export const useUploadProgress = () => {
  const [progress, setProgress] = useState<UploadProgress>(IDLE);
  const phaseRef = useRef<UploadPhase>('idle');
  const controllerRef = useRef<AbortController | null>(null);

  const update = useCallback((next: UploadProgress) => {
    phaseRef.current = next.phase;
    setProgress(next);
  }, []);

  const track = useCallback(
    async <T>(files: File[], send: (options: UploadRequestOptions) => Promise<T>): Promise<T> => {
      const controller = new AbortController();
      controllerRef.current = controller;
      // event.total covers the whole multipart body; the file sizes are only a fallback for when it is missing.
      const fallbackTotal = files.reduce((sum, f) => sum + f.size, 0);
      let samples: ProgressSample[] = [];
      update({ ...IDLE, phase: 'sending', total: fallbackTotal });

      const onUploadProgress = (event: AxiosProgressEvent) => {
        if (controllerRef.current !== controller || phaseRef.current !== 'sending') return;
        const total = event.total || fallbackTotal;
        const loaded = Math.min(event.loaded, total);
        if (loaded >= total) {
          update({ phase: 'processing', loaded: total, total, bytesPerSecond: null, secondsLeft: null });
          return;
        }
        samples = addSample(samples, { time: Date.now(), loaded });
        const bytesPerSecond = transferRate(samples);
        update({ phase: 'sending', loaded, total, bytesPerSecond, secondsLeft: timeLeft(loaded, total, bytesPerSecond) });
      };

      try {
        const result = await send({ signal: controller.signal, onUploadProgress });
        if (controllerRef.current === controller) update(IDLE);
        return result;
      } catch (error) {
        if (controllerRef.current === controller) update(isUploadCancelled(error) ? { ...IDLE, phase: 'cancelled' } : IDLE);
        throw error;
      } finally {
        if (controllerRef.current === controller) controllerRef.current = null;
      }
    },
    [update]
  );

  const cancel = useCallback(() => {
    if (phaseRef.current === 'sending') controllerRef.current?.abort();
  }, []);

  useEffect(() => () => {
    if (phaseRef.current === 'sending') controllerRef.current?.abort();
  }, []);

  return { progress, track, cancel };
};
