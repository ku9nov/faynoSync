import { afterEach, describe, expect, it, vi } from 'vitest';
import { act, renderHook } from '@testing-library/react';
import { CanceledError, type AxiosProgressEvent } from 'axios';
import {
  addSample,
  formatBytes,
  formatDuration,
  formatSpeed,
  isUploadCancelled,
  timeLeft,
  transferRate,
  uploadPercent,
  useUploadProgress,
  type UploadRequestOptions,
} from '@/hooks/useUploadProgress';

const MB = 1024 * 1024;

describe('formatBytes', () => {
  it.each([
    [0, '0 B'],
    [512, '512 B'],
    [1023.9, '1023 B'],
    [1024, '1.0 KB'],
    [1536, '1.5 KB'],
    [5 * MB, '5.0 MB'],
    [1.25 * 1024 * MB, '1.3 GB'],
    [3 * 1024 * 1024 * MB, '3.0 TB'],
    [5000 * 1024 * 1024 * MB, '5000.0 TB'],
  ])('%s → %s', (bytes, expected) => {
    expect(formatBytes(bytes)).toBe(expected);
  });
});

describe('formatSpeed', () => {
  it('shows a dash until a rate is known', () => {
    expect(formatSpeed(null)).toBe('—');
  });

  it('formats bytes per second', () => {
    expect(formatSpeed(2.5 * MB)).toBe('2.5 MB/s');
    expect(formatSpeed(0)).toBe('0 B/s');
  });
});

describe('formatDuration', () => {
  it.each([
    [null, '—'],
    [0, '0s'],
    [0.2, '1s'],
    [45, '45s'],
    [59.5, '1m 00s'],
    [125, '2m 05s'],
    [3599, '59m 59s'],
    [3600, '1h 00m'],
    [3725, '1h 02m'],
  ])('%s → %s', (seconds, expected) => {
    expect(formatDuration(seconds)).toBe(expected);
  });
});

describe('uploadPercent', () => {
  it.each([
    [0, 100, 0],
    [1, 3, 33],
    [999, 1000, 99],
    [1000, 1000, 100],
    [2000, 1000, 100],
    [5, 0, 0],
  ])('%s of %s → %s%%', (loaded, total, expected) => {
    expect(uploadPercent(loaded, total)).toBe(expected);
  });
});

describe('transferRate', () => {
  it('needs two samples at least a second apart', () => {
    expect(transferRate([])).toBeNull();
    expect(transferRate([{ time: 0, loaded: 0 }])).toBeNull();
    expect(transferRate([{ time: 0, loaded: 0 }, { time: 999, loaded: MB }])).toBeNull();
  });

  it('measures bytes per second across the window', () => {
    expect(transferRate([{ time: 0, loaded: 0 }, { time: 500, loaded: MB }, { time: 2000, loaded: 4 * MB }])).toBe(2 * MB);
  });

  it('drops samples older than the window', () => {
    let samples = [{ time: 0, loaded: 0 }];
    samples = addSample(samples, { time: 4000, loaded: 40 * MB });
    samples = addSample(samples, { time: 6000, loaded: 42 * MB });
    expect(samples.map((s) => s.time)).toEqual([4000, 6000]);
    expect(transferRate(samples)).toBe(MB);
  });
});

describe('timeLeft', () => {
  it('divides the remaining bytes by the rate', () => {
    expect(timeLeft(4 * MB, 10 * MB, 2 * MB)).toBe(3);
  });

  it('is unknown without a rate', () => {
    expect(timeLeft(0, 10, null)).toBeNull();
    expect(timeLeft(0, 10, 0)).toBeNull();
  });
});

describe('isUploadCancelled', () => {
  it('recognises an aborted request only', () => {
    expect(isUploadCancelled(new CanceledError())).toBe(true);
    expect(isUploadCancelled(new Error('Network Error'))).toBe(false);
    expect(isUploadCancelled(undefined)).toBe(false);
  });
});

describe('useUploadProgress', () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  // Stands in for axios: rejects with ERR_CANCELED when the signal aborts, like the xhr adapter.
  const pendingRequest = () => {
    let options!: UploadRequestOptions;
    let resolve!: (value: string) => void;
    let reject!: (error: unknown) => void;
    const send = (opts: UploadRequestOptions) => {
      options = opts;
      return new Promise<string>((res, rej) => {
        resolve = res;
        reject = rej;
        (opts.signal as AbortSignal).addEventListener('abort', () => rej(new CanceledError()));
      });
    };
    const report = (loaded: number, total?: number) =>
      act(() => {
        options.onUploadProgress?.({ loaded, total, bytes: 0, lengthComputable: total !== undefined } as AxiosProgressEvent);
      });
    return { send, report, signal: () => options.signal as AbortSignal, resolve: (v: string) => resolve(v), reject: (e: unknown) => reject(e) };
  };

  const files = [new File(['x'.repeat(300)], 'a.bin'), new File(['x'.repeat(700)], 'b.bin')];

  it('reports bytes, speed and time left, then processing, then idle', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(0);
    const { result } = renderHook(() => useUploadProgress());
    const request = pendingRequest();
    let done!: Promise<string>;
    act(() => {
      done = result.current.track(files, request.send);
    });
    expect(result.current.progress).toEqual({ phase: 'sending', loaded: 0, total: 1000, bytesPerSecond: null, secondsLeft: null });

    request.report(1 * MB, 10 * MB);
    expect(result.current.progress).toMatchObject({ phase: 'sending', loaded: MB, total: 10 * MB, bytesPerSecond: null });

    vi.setSystemTime(2000);
    request.report(5 * MB, 10 * MB);
    expect(result.current.progress).toMatchObject({ phase: 'sending', loaded: 5 * MB, bytesPerSecond: 2 * MB, secondsLeft: 2.5 });

    request.report(10 * MB, 10 * MB);
    expect(result.current.progress).toMatchObject({ phase: 'processing', loaded: 10 * MB, total: 10 * MB });

    // A late event must not drag the bar back out of processing.
    request.report(9 * MB, 10 * MB);
    expect(result.current.progress.phase).toBe('processing');

    await act(async () => {
      request.resolve('ok');
      await expect(done).resolves.toBe('ok');
    });
    expect(result.current.progress.phase).toBe('idle');
  });

  it('falls back to the file sizes when the total is missing', () => {
    const { result } = renderHook(() => useUploadProgress());
    const request = pendingRequest();
    act(() => {
      void result.current.track(files, request.send).catch(() => {});
    });
    request.report(250);
    expect(result.current.progress).toMatchObject({ phase: 'sending', loaded: 250, total: 1000 });
    request.report(1200);
    expect(result.current.progress).toMatchObject({ phase: 'processing', loaded: 1000, total: 1000 });
  });

  it('cancel aborts while sending and ends in the cancelled state', async () => {
    const { result } = renderHook(() => useUploadProgress());
    const request = pendingRequest();
    let done!: Promise<string>;
    act(() => {
      done = result.current.track(files, request.send);
    });
    request.report(100, 1000);
    await act(async () => {
      result.current.cancel();
      await expect(done).rejects.toBeInstanceOf(CanceledError);
    });
    expect(request.signal().aborted).toBe(true);
    expect(result.current.progress.phase).toBe('cancelled');
  });

  it('cancel does nothing once every byte is sent', async () => {
    const { result } = renderHook(() => useUploadProgress());
    const request = pendingRequest();
    let done!: Promise<string>;
    act(() => {
      done = result.current.track(files, request.send);
    });
    request.report(1000, 1000);
    act(() => result.current.cancel());
    expect(request.signal().aborted).toBe(false);
    expect(result.current.progress.phase).toBe('processing');
    await act(async () => {
      request.resolve('ok');
      await done;
    });
  });

  it('a failed request goes back to idle and rethrows', async () => {
    const { result } = renderHook(() => useUploadProgress());
    const request = pendingRequest();
    let done!: Promise<string>;
    act(() => {
      done = result.current.track(files, request.send);
    });
    const failure = new Error('Network Error');
    await act(async () => {
      request.reject(failure);
      await expect(done).rejects.toBe(failure);
    });
    expect(result.current.progress.phase).toBe('idle');
  });

  it('unmounting while sending aborts the request', async () => {
    const { result, unmount } = renderHook(() => useUploadProgress());
    const request = pendingRequest();
    let done!: Promise<string>;
    act(() => {
      done = result.current.track(files, request.send);
    });
    request.report(100, 1000);
    unmount();
    expect(request.signal().aborted).toBe(true);
    await expect(done).rejects.toBeInstanceOf(CanceledError);
  });

  it('unmounting while the server processes leaves the request running', async () => {
    const { result, unmount } = renderHook(() => useUploadProgress());
    const request = pendingRequest();
    let done!: Promise<string>;
    act(() => {
      done = result.current.track(files, request.send);
    });
    request.report(1000, 1000);
    unmount();
    expect(request.signal().aborted).toBe(false);
    request.resolve('ok');
    await expect(done).resolves.toBe('ok');
  });
});
