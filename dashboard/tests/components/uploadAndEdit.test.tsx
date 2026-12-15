import { afterEach, beforeEach, describe, expect, it, onTestFinished, vi } from 'vitest';
import { act, screen, waitFor, within } from '@testing-library/react';
import { HttpResponse } from 'msw';
import type { AxiosProgressEvent } from 'axios';
import axiosInstance from '@/config/axios';
import { server } from '../msw';
import { renderWithProviders } from '../render';
import { callsTo, db, lastCall, route, useFakeApi, version } from '../fakeApi';
import type { UserEvent } from '@testing-library/user-event';
import { file, pick } from '../helpers';
import { UploadModal } from '@/components/modals/UploadModal';
import { HomePage } from '@/pages/HomePage';

afterEach(() => {
  vi.clearAllTimers();
  vi.useRealTimers();
});

beforeEach(() => {
  useFakeApi();
  db.platforms.push({
    ID: 'pl-3',
    PlatformName: 'macos',
    Updated_at: '',
    Updaters: [
      { type: 'manual', default: true },
      { type: 'tauri', default: false },
    ],
  });
});

const fileInput = () => document.querySelector('input[type="file"]') as HTMLInputElement;

const MB = 1024 * 1024;

// MSW answers an XHR with one synthetic upload progress event (loaded = total) right before the
// response, so it cannot show bytes in flight. The test takes over onUploadProgress at the axios
// config level and reports them by hand.
const captureUpload = () => {
  const upload: { report?: (loaded: number, total?: number) => void; signal?: AbortSignal } = {};
  const id = axiosInstance.interceptors.request.use((config) => {
    const onUploadProgress = config.onUploadProgress;
    if (onUploadProgress) {
      config.onUploadProgress = undefined;
      upload.signal = config.signal as AbortSignal;
      upload.report = (loaded, total) =>
        act(() => {
          onUploadProgress({ loaded, total, bytes: 0, lengthComputable: total !== undefined } as AxiosProgressEvent);
        });
    }
    return config;
  });
  onTestFinished(() => axiosInstance.interceptors.request.eject(id));
  return upload;
};

// The response waits for release(); a request the test leaves in flight is released once it ends.
const heldRoute = (path: string, body: Record<string, unknown>) => {
  let release!: () => void;
  const released = new Promise<void>((r) => { release = r; });
  onTestFinished(() => release());
  const handler = route('post', path, async () => {
    await released;
    return HttpResponse.json(body);
  });
  return { handler, release };
};

describe('UploadModal', () => {
  const renderUpload = () => {
    const onClose = vi.fn();
    const utils = renderWithProviders(<UploadModal onClose={onClose} />);
    return { ...utils, onClose };
  };

  it('uploads files with the picked metadata', async () => {
    server.use(route('post', '/upload', () => HttpResponse.json({ uploadResult: { Uploaded: 'ok' } })));
    const { user, onClose } = renderUpload();
    await pick(user, 'App name', 'alpha');
    await user.type(screen.getByPlaceholderText('e.g., 0.0.1.0'), '2.0.0');
    await pick(user, 'Channel', 'nightly');
    await pick(user, 'Platform', 'windows');
    expect(screen.getByRole('combobox', { name: 'Updater' })).toHaveTextContent('manual');
    await pick(user, 'Updater', 'squirrel_windows');
    await pick(user, 'Architecture', 'amd64');
    await user.click(screen.getByRole('checkbox', { name: 'Publish' }));
    await user.click(screen.getByRole('checkbox', { name: 'Intermediate' }));
    await user.type(screen.getByPlaceholderText(/Changes in this version/), '- fixed');
    await user.upload(fileInput(), [file('Setup.exe'), file('RELEASES')]);
    expect(screen.getByText('Setup.exe')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Upload' }));

    expect(await screen.findByText('Files uploaded successfully!')).toBeInTheDocument();
    const call = lastCall('POST', '/upload');
    expect(call.form?.data).toEqual({
      app_name: 'alpha',
      version: '2.0.0',
      channel: 'nightly',
      publish: true,
      critical: false,
      intermediate: true,
      platform: 'windows',
      arch: 'amd64',
      changelog: '- fixed',
      updater: 'squirrel_windows',
    });
    expect(call.files).toEqual(['file:Setup.exe', 'file:RELEASES']);
    await waitFor(() => expect(onClose).toHaveBeenCalled());
  });

  it('preselects the app it was opened from', async () => {
    renderWithProviders(<UploadModal onClose={vi.fn()} initialAppName="alpha" />);
    expect(await screen.findByRole('combobox', { name: 'App name' })).toHaveTextContent('alpha');
  });

  const fillTauriUpload = async (user: UserEvent) => {
    await pick(user, 'App name', 'alpha');
    await user.type(screen.getByPlaceholderText('e.g., 0.0.1.0'), '1.0.0');
    await pick(user, 'Platform', 'macos');
    await pick(user, 'Updater', 'tauri');
    await user.type(screen.getByPlaceholderText('Enter signature for Tauri updater'), 'sig==');
    await user.upload(fileInput(), file('app.tar.gz'));
  };

  it('sends the tauri signature', async () => {
    server.use(route('post', '/upload', () => HttpResponse.json({})));
    const { user } = renderUpload();
    await fillTauriUpload(user);
    await user.click(screen.getByRole('button', { name: 'Upload' }));
    await waitFor(() => expect(lastCall('POST', '/upload')).toBeDefined());
    expect(lastCall('POST', '/upload').form?.data).toMatchObject({ updater: 'tauri', signature: 'sig==' });
  });

  it('omits the manual updater and the stale tauri signature', async () => {
    server.use(route('post', '/upload', () => HttpResponse.json({})));
    const { user } = renderUpload();
    await fillTauriUpload(user);
    await pick(user, 'Updater', 'manual');
    expect(screen.queryByPlaceholderText('Enter signature for Tauri updater')).toBeNull();
    await user.click(screen.getByRole('button', { name: 'Upload' }));
    await waitFor(() => expect(callsTo('POST', '/upload')).toHaveLength(1));
    const data = lastCall('POST', '/upload').form?.data as Record<string, unknown>;
    expect(data.updater).toBeUndefined();
    expect(data.signature).toBeUndefined();
  });

  it('switching platform resets the updater', async () => {
    const { user } = renderUpload();
    await pick(user, 'App name', 'alpha');
    await pick(user, 'Platform', 'macos');
    await pick(user, 'Updater', 'tauri');
    expect(screen.getByPlaceholderText('Enter signature for Tauri updater')).toBeInTheDocument();
    await pick(user, 'Platform', 'linux');
    expect(screen.queryByRole('combobox', { name: 'Updater' })).toBeNull();
    expect(screen.queryByPlaceholderText('Enter signature for Tauri updater')).toBeNull();
  });

  it('does not submit without files', async () => {
    const { user } = renderUpload();
    await pick(user, 'App name', 'alpha');
    await user.type(screen.getByPlaceholderText('e.g., 0.0.1.0'), '1.0.0');
    await user.click(screen.getByRole('button', { name: 'Upload' }));
    expect(callsTo('POST', '/upload')).toHaveLength(0);
  });

  it('shows the server error', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {});
    server.use(route('post', '/upload', () => HttpResponse.json({ error: 'version already exists' }, { status: 409 })));
    const { user, onClose } = renderUpload();
    await pick(user, 'App name', 'alpha');
    await user.type(screen.getByPlaceholderText('e.g., 0.0.1.0'), '1.0.0');
    await user.upload(fileInput(), file('a.bin'));
    await user.click(screen.getByRole('button', { name: 'Upload' }));
    expect(await screen.findByText('Upload failed')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Show details' }));
    expect(screen.getByText('version already exists')).toBeInTheDocument();
    expect(onClose).not.toHaveBeenCalled();
  });

  it('asks to create an app first', async () => {
    db.apps = [];
    renderUpload();
    expect(await screen.findByText(/You don't have created applications/)).toBeInTheDocument();
  });

  const startUpload = async (user: UserEvent, content = 'bytes') => {
    await pick(user, 'App name', 'alpha');
    await user.type(screen.getByPlaceholderText('e.g., 0.0.1.0'), '2.0.0');
    await user.upload(fileInput(), file('Setup.exe', content));
    await user.click(screen.getByRole('button', { name: 'Upload' }));
  };

  it('shows bytes, speed and time left while sending, then closes and refreshes the list', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(0);
    const upload = captureUpload();
    const { handler, release } = heldRoute('/upload', { 'uploadResult.Uploaded': 'v-1' });
    server.use(handler);
    const { user, onClose } = renderUpload();
    await startUpload(user);
    await waitFor(() => expect(upload.report).toBeDefined());

    const bar = screen.getByRole('progressbar', { name: 'Upload progress' });
    expect(bar).toHaveAttribute('aria-valuenow', '0');
    expect(screen.getByRole('status')).toHaveTextContent('Uploading files…');
    expect(screen.getByRole('button', { name: 'Cancel upload' })).toBeEnabled();

    upload.report!(1 * MB, 10 * MB);
    expect(bar).toHaveAttribute('aria-valuenow', '10');
    expect(screen.getByText('1.0 MB of 10.0 MB')).toBeInTheDocument();
    expect(screen.getByText('estimating time left')).toBeInTheDocument();

    vi.setSystemTime(2000);
    upload.report!(5 * MB, 10 * MB);
    expect(bar).toHaveAttribute('aria-valuenow', '50');
    expect(bar).toHaveAttribute('aria-valuetext', '50%, 5.0 MB of 10.0 MB');
    expect(screen.getByText('50%')).toBeInTheDocument();
    expect(screen.getByText('5.0 MB of 10.0 MB')).toBeInTheDocument();
    expect(screen.getByText('2.0 MB/s')).toBeInTheDocument();
    expect(screen.getByText('3s left')).toBeInTheDocument();

    const listFetches = callsTo('GET', '/app/list').length;
    release();
    expect(await screen.findByText('Files uploaded successfully!')).toBeInTheDocument();
    expect(screen.queryByRole('progressbar')).toBeNull();
    await waitFor(() => expect(onClose).toHaveBeenCalled());
    await waitFor(() => expect(callsTo('GET', '/app/list').length).toBeGreaterThan(listFetches));
    expect(upload.signal!.aborted).toBe(false);
  });

  it('uses the file sizes when the browser reports no total', async () => {
    const upload = captureUpload();
    server.use(heldRoute('/upload', {}).handler);
    const { user } = renderUpload();
    await startUpload(user, 'x'.repeat(2048));
    await waitFor(() => expect(upload.report).toBeDefined());
    upload.report!(1024);
    expect(screen.getByRole('progressbar', { name: 'Upload progress' })).toHaveAttribute('aria-valuenow', '50');
    expect(screen.getByText('1.0 KB of 2.0 KB')).toBeInTheDocument();
  });

  it('cancels while sending and shows it as cancelled, not as an error', async () => {
    const errors = vi.spyOn(console, 'error');
    const upload = captureUpload();
    server.use(heldRoute('/upload', {}).handler);
    const { user, onClose } = renderUpload();
    await startUpload(user);
    await waitFor(() => expect(upload.report).toBeDefined());
    upload.report!(1 * MB, 10 * MB);

    await user.click(screen.getByRole('button', { name: 'Cancel upload' }));
    expect(await screen.findByText('Upload cancelled. Nothing was saved.')).toBeInTheDocument();
    expect(upload.signal!.aborted).toBe(true);
    expect(screen.queryByRole('progressbar')).toBeNull();
    expect(screen.queryByText('Upload failed')).toBeNull();
    expect(errors).not.toHaveBeenCalledWith('Upload failed:', expect.anything());
    expect(onClose).not.toHaveBeenCalled();
    expect(screen.getByRole('button', { name: 'Cancel' })).toBeEnabled();
    expect(screen.getByRole('button', { name: 'Upload' })).toBeEnabled();
    expect(screen.getByText('Setup.exe')).toBeInTheDocument();
  });

  it('keeps Cancel and Close disabled while the server stores the files', async () => {
    const upload = captureUpload();
    const { handler, release } = heldRoute('/upload', { 'uploadResult.Uploaded': 'v-1' });
    server.use(handler);
    const { user, onClose } = renderUpload();
    await startUpload(user);
    await waitFor(() => expect(upload.report).toBeDefined());

    upload.report!(10 * MB, 10 * MB);
    expect(screen.getByRole('status')).toHaveTextContent('All files sent, the server is storing them…');
    expect(screen.getByRole('progressbar', { name: 'Upload progress' })).toHaveAttribute('aria-valuenow', '100');
    expect(screen.queryByRole('button', { name: 'Cancel upload' })).toBeNull();
    expect(screen.getByRole('button', { name: 'Cancel' })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Close' })).toBeDisabled();

    release();
    await waitFor(() => expect(onClose).toHaveBeenCalled());
    expect(upload.signal!.aborted).toBe(false);
  });

  it('closing the modal mid-upload aborts the request', async () => {
    const upload = captureUpload();
    server.use(heldRoute('/upload', {}).handler);
    const { user, onClose, unmount } = renderUpload();
    await startUpload(user);
    await waitFor(() => expect(upload.report).toBeDefined());
    upload.report!(1 * MB, 10 * MB);
    await user.click(screen.getByRole('button', { name: 'Close' }));
    expect(onClose).toHaveBeenCalled();
    // The owner unmounts the modal on close.
    unmount();
    expect(upload.signal!.aborted).toBe(true);
  });

  it('removes a picked file', async () => {
    const { user } = renderUpload();
    await pick(user, 'App name', 'alpha');
    await user.upload(fileInput(), [file('a.bin'), file('b.bin')]);
    await user.click(screen.getAllByRole('button', { name: 'Remove file' })[0]);
    expect(screen.queryByText('a.bin')).toBeNull();
    expect(screen.getByText('b.bin')).toBeInTheDocument();
  });
});

describe('EditVersionModal', () => {
  const openEditor = async (overrides: Record<string, unknown> = {}) => {
    db.versions = [version('1', overrides)];
    const utils = renderWithProviders(<HomePage />, { route: '/applications/alpha', path: '/applications/:appName' });
    await screen.findByTitle('Version 1.0.1');
    const card = screen.getByTitle('Version 1.0.1').closest('.sharedCard') as HTMLElement;
    await utils.user.click(within(card).getByRole('button', { name: 'Edit' }));
    const modal = screen.getByRole('heading', { name: 'Edit version 1.0.1' });
    expect(modal).toBeInTheDocument();
    return utils;
  };

  const updateHandler = () =>
    route('post', '/apps/update', () => HttpResponse.json({ updatedResult: { Updated: true } }));

  it('blocks a second save while the first one is finishing', async () => {
    // Created up front: the handler runs only after route() reads the body, so a resolver
    // assigned inside it may not exist yet when the test releases the request.
    let release!: () => void;
    const released = new Promise<void>((r) => { release = r; });
    server.use(
      route('post', '/apps/update', async () => {
        await released;
        return HttpResponse.json({ updatedResult: { Updated: true } });
      }),
    );
    const { user } = await openEditor();
    const save = screen.getByRole('button', { name: 'Save changes' });
    await user.click(save);
    await waitFor(() => expect(save).toBeDisabled());
    // Without files there is nothing to track: no bar, and Cancel still just closes.
    expect(screen.queryByRole('progressbar')).toBeNull();
    expect(within(editor()).getByRole('button', { name: 'Cancel' })).toBeEnabled();
    await user.click(save);
    release();
    await waitFor(() => expect(screen.queryByRole('heading', { name: 'Edit version 1.0.1' })).toBeNull());
    expect(callsTo('POST', '/apps/update')).toHaveLength(1);
  });

  it('saves flags, changelog and rollout', async () => {
    server.use(updateHandler());
    const { user } = await openEditor({ RolloutPercent: 50 });
    expect(screen.getByRole('checkbox', { name: 'Published' })).toBeChecked();
    expect(screen.getByLabelText('Rollout percent')).toHaveValue(50);
    expect(screen.getByText('Ramping')).toBeInTheDocument();

    await user.click(screen.getByRole('checkbox', { name: 'Published' }));
    await user.click(screen.getByRole('checkbox', { name: 'Critical' }));
    const changelog = screen.getByPlaceholderText('Enter changelog in Markdown format...');
    await user.clear(changelog);
    await user.type(changelog, '**new**');
    await user.click(screen.getByRole('button', { name: 'Increase by 5' }));
    await user.click(screen.getByRole('button', { name: 'Save changes' }));

    await waitFor(() => expect(lastCall('POST', '/apps/update')).toBeDefined());
    const call = lastCall('POST', '/apps/update');
    expect(call.form?.data).toEqual({
      id: '1',
      app_name: 'alpha',
      version: '1.0.1',
      channel: 'stable',
      publish: false,
      critical: true,
      intermediate: false,
      changelog: '**new**',
      rollout: 55,
    });
    expect(call.files).toEqual([]);
    await waitFor(() => expect(screen.queryByRole('heading', { name: 'Edit version 1.0.1' })).toBeNull());
  });

  it.each([
    ['0', 'Paused', 'Paused — no new device is offered this version.'],
    ['5', 'Canary', 'Offered to 5 of every 100 devices on stable.'],
    ['100', 'Full rollout', 'Every device on stable is offered this version.'],
    ['250', 'Full rollout', 'Every device on stable is offered this version.'],
  ])('rollout %s%% reads as %s', async (value, zone, hint) => {
    const { user } = await openEditor();
    const input = screen.getByLabelText('Rollout percent');
    await user.clear(input);
    await user.type(input, value);
    expect(screen.getByText(zone)).toBeInTheDocument();
    expect(screen.getByText(hint)).toBeInTheDocument();
  });

  it('confirms the save before closing', async () => {
    server.use(updateHandler());
    const { user } = await openEditor();
    await user.click(screen.getByRole('checkbox', { name: 'Published' }));
    await user.click(screen.getByRole('button', { name: 'Save changes' }));
    expect(await screen.findByText('Changes saved successfully!')).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: 'Edit version 1.0.1' })).toBeInTheDocument();
    expect(screen.getByRole('checkbox', { name: 'Published' })).not.toBeChecked();
    await waitFor(() => expect(screen.queryByRole('heading', { name: 'Edit version 1.0.1' })).toBeNull());
  });

  it('does not go below 0 or above 100 with the buttons', async () => {
    const { user } = await openEditor({ RolloutPercent: 2 });
    await user.click(screen.getByRole('button', { name: 'Decrease by 5' }));
    expect(screen.getByLabelText('Rollout percent')).toHaveValue(0);
    await user.clear(screen.getByLabelText('Rollout percent'));
    await user.type(screen.getByLabelText('Rollout percent'), '98');
    await user.click(screen.getByRole('button', { name: 'Increase by 5' }));
    expect(screen.getByLabelText('Rollout percent')).toHaveValue(100);
  });

  it('adds files only once platform and arch are picked', async () => {
    server.use(updateHandler());
    const { user } = await openEditor();
    await user.upload(fileInput(), file('extra.rpm'));
    const save = screen.getByRole('button', { name: 'Save changes' });
    expect(save).toBeDisabled();
    await pick(user, 'Platform', 'windows');
    expect(save).toBeDisabled();
    await pick(user, 'Architecture', 'arm64');
    expect(save).toBeEnabled();
    await pick(user, 'Updater', 'squirrel_windows');
    await user.click(save);
    await waitFor(() => expect(lastCall('POST', '/apps/update')).toBeDefined());
    const call = lastCall('POST', '/apps/update');
    expect(call.form?.data).toMatchObject({ platform: 'windows', arch: 'arm64', updater: 'squirrel_windows' });
    expect(call.files).toEqual(['file:extra.rpm']);
  });

  it('shows the save error and stays open', async () => {
    server.use(route('post', '/apps/update', () => HttpResponse.json({ error: 'locked' }, { status: 400 })));
    const { user } = await openEditor();
    await user.click(screen.getByRole('button', { name: 'Save changes' }));
    expect(await screen.findByText('locked')).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: 'Edit version 1.0.1' })).toBeInTheDocument();
  });

  it('deletes an artifact after typing platform/arch', async () => {
    server.use(route('post', '/artifact/delete', () => HttpResponse.json({})));
    const { user } = await openEditor({
      Artifacts: [
        { ID: 'a', link: 'l1', platform: 'linux', arch: 'amd64', package: '.deb' },
        { ID: 'b', link: 'l2', platform: 'windows', arch: 'arm64', package: '.exe' },
      ],
    });
    const editor = screen.getByRole('heading', { name: 'Edit version 1.0.1' }).parentElement!.parentElement as HTMLElement;
    await user.click(within(editor).getAllByRole('button', { name: 'Delete' })[1]);
    expect(screen.getByText('To delete artifact please enter this windows/arm64:')).toBeInTheDocument();
    await user.type(screen.getByPlaceholderText('Enter platform/arch'), 'windows/arm64');
    const confirmForm = screen.getByPlaceholderText('Enter platform/arch').closest('form') as HTMLElement;
    await user.click(within(confirmForm).getByRole('button', { name: 'Delete' }));
    expect(await screen.findByText('Artifact deleted')).toBeInTheDocument();
    expect(lastCall('POST', '/artifact/delete').form?.data).toEqual({
      id: '1',
      app_name: 'alpha',
      version: '1.0.1',
      artifacts_to_delete: ['1'],
    });
  });

  it('unsigns a TUF artifact and records it', async () => {
    db.apps = db.apps.map((a) => (a.AppName === 'alpha' ? { ...a, Tuf: true } : a));
    server.use(route('post', '/tuf/v1/artifacts/delete', () => HttpResponse.json({ data: { task_id: 'unsign-1' } })));
    const { user } = await openEditor({
      Artifacts: [{ ID: 'a', link: 'l1', platform: 'linux', arch: 'amd64', package: '.deb', TufTaskID: 't', TufSigned: true }],
    });
    await user.click(await screen.findByRole('button', { name: 'Unsign artifact from TUF' }));
    await waitFor(() => expect(lastCall('POST', '/tuf/v1/artifacts/delete')).toBeDefined());
    expect(lastCall('POST', '/tuf/v1/artifacts/delete').json).toEqual({
      id: '1',
      app_name: 'alpha',
      version: '1.0.1',
      artifacts_to_delete: ['0'],
    });
    // The request is recorded before the editor receives the response and writes history.
    expect(await screen.findByText('Artifact unsigned')).toBeInTheDocument();
    expect(JSON.parse(localStorage.getItem('tuf-history')!)[0]).toMatchObject({
      operation: 'unsign',
      taskId: 'unsign-1',
      version: '1.0.1',
    });
    expect((await screen.findAllByTitle('Publish TUF artifacts')).length).toBeGreaterThan(0);
  });

  it('records failed TUF publishes in history', async () => {
    db.apps = db.apps.map((a) => (a.AppName === 'alpha' ? { ...a, Tuf: true } : a));
    server.use(route('post', '/tuf/v1/artifacts/publish', () => HttpResponse.json({ message: 'signer offline' }, { status: 503 })));
    const { user } = await openEditor({
      Artifacts: [{ ID: 'a', link: 'l1', platform: 'linux', arch: 'amd64', package: '.deb', TufTaskID: null, TufSigned: false }],
    });
    const publishButtons = await screen.findAllByTitle('Publish TUF artifacts');
    await user.click(publishButtons[publishButtons.length - 1]);
    expect(await screen.findByText('signer offline')).toBeInTheDocument();
    expect(JSON.parse(localStorage.getItem('tuf-history')!)[0]).toMatchObject({ operation: 'publish', status: 'failed' });
  });
  const editor = () => screen.getByRole('heading', { name: 'Edit version 1.0.1' }).parentElement!.parentElement as HTMLElement;
  const tufApp = () => {
    db.apps = db.apps.map((a) => (a.AppName === 'alpha' ? { ...a, Tuf: true } : a));
  };

  it('sends the tauri signature and resets the selection when the first file is removed', async () => {
    server.use(updateHandler());
    const { user } = await openEditor();
    await user.upload(fileInput(), [file('app.tar.gz'), file('app.sig')]);
    await pick(user, 'Platform', 'macos');
    await pick(user, 'Architecture', 'arm64');
    await pick(user, 'Updater', 'tauri');
    await user.type(screen.getByPlaceholderText('Enter signature for Tauri updater'), 'sig-1');
    await user.click(screen.getAllByRole('button', { name: 'Remove file' })[1]);
    expect(screen.getByPlaceholderText('Enter signature for Tauri updater')).toHaveValue('sig-1');
    await user.click(screen.getByRole('button', { name: 'Save changes' }));
    await waitFor(() => expect(lastCall('POST', '/apps/update')).toBeDefined());
    expect(lastCall('POST', '/apps/update').form?.data).toMatchObject({ platform: 'macos', arch: 'arm64', updater: 'tauri', signature: 'sig-1' });
    expect(lastCall('POST', '/apps/update').files).toEqual(['file:app.tar.gz']);
  });

  it('clears platform, arch and updater when the first file is removed', async () => {
    const { user } = await openEditor();
    await user.upload(fileInput(), file('a.deb'));
    await pick(user, 'Platform', 'macos');
    await pick(user, 'Architecture', 'arm64');
    await pick(user, 'Updater', 'tauri');
    await user.click(screen.getByRole('button', { name: 'Remove file' }));
    expect(screen.queryByPlaceholderText('Enter signature for Tauri updater')).toBeNull();
    await user.upload(fileInput(), file('b.deb'));
    expect(screen.getByRole('button', { name: 'Save changes' })).toBeDisabled();
  });

  it('previews the changelog as markdown', async () => {
    const { user } = await openEditor();
    const changelog = screen.getByPlaceholderText('Enter changelog in Markdown format...');
    await user.clear(changelog);
    await user.type(changelog, '**bold** note');
    await user.click(within(editor()).getByRole('button', { name: 'Preview' }));
    expect(within(editor()).getByText('bold', { selector: 'strong' })).toBeInTheDocument();
    await user.click(within(editor()).getByRole('button', { name: 'Edit' }));
    expect(screen.getByPlaceholderText('Enter changelog in Markdown format...')).toHaveValue('**bold** note');
  });

  it('shows a network failure when saving', async () => {
    server.use(route('post', '/apps/update', () => HttpResponse.error()));
    const { user } = await openEditor();
    await user.click(screen.getByRole('button', { name: 'Save changes' }));
    expect(await screen.findByText('Failed to update')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Show details' }));
    expect(screen.getByText('Network Error')).toBeInTheDocument();
  });

  it('keeps the artifact when deleting it fails', async () => {
    server.use(route('post', '/artifact/delete', () => HttpResponse.json({ error: 'artifact in use', details: 'referenced by feed' }, { status: 409 })));
    const { user } = await openEditor();
    await user.click(within(editor()).getByRole('button', { name: 'Delete' }));
    await user.type(screen.getByPlaceholderText('Enter platform/arch'), 'linux/amd64');
    const confirmForm = screen.getByPlaceholderText('Enter platform/arch').closest('form') as HTMLElement;
    await user.click(within(confirmForm).getByRole('button', { name: 'Delete' }));
    expect(await screen.findByText('artifact in use')).toBeInTheDocument();
    expect(within(editor()).getByRole('button', { name: 'Download' })).toBeInTheDocument();
  });

  it('says when a version has no artifacts', async () => {
    await openEditor({ Artifacts: [] });
    expect(screen.getByText(/This version has no artifacts yet/)).toBeInTheDocument();
  });

  it.each([
    ['a download_url', { download_url: 'https://cdn.example/1.bin?sig=x' }, 200, 'https://cdn.example/1.bin?sig=x'],
    ['a direct file', 'binary', 200, 'http://localhost:3000/download/1.bin'],
    ['an error', { error: 'nope' }, 401, 'http://localhost:3000/download/1.bin'],
  ])('downloads an artifact via %s', async (_, body, status, expected) => {
    server.use(route('get', '/download/1.bin', () => (typeof body === 'string' ? new HttpResponse(body, { status }) : HttpResponse.json(body, { status }))));
    const open = vi.spyOn(window, 'open').mockImplementation(() => null);
    const { user } = await openEditor();
    await user.click(within(editor()).getByRole('button', { name: 'Download' }));
    await waitFor(() => expect(open).toHaveBeenCalledWith(expected, '_blank', 'noopener,noreferrer'));
  });

  it('marks a TUF version without signing tasks as unsigned', async () => {
    tufApp();
    await openEditor({ Artifacts: [{ ID: 'a', link: 'l1', platform: 'linux', arch: 'amd64', package: '.deb' }] });
    expect(within(editor()).getByText('TUF unsigned')).toHaveAttribute('title', 'No artifact is signed');
  });

  it('publishes TUF artifacts from the editor and refetches the versions', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    tufApp();
    localStorage.setItem('tuf-history', JSON.stringify([{ id: 'old', operation: 'bootstrap' }]));
    server.use(route('post', '/tuf/v1/artifacts/publish', () => HttpResponse.json({ data: { task_id: 'pub-1', last_update: '2026-11-16T09:00:00Z' } })));
    const { user } = await openEditor({
      Artifacts: [{ ID: 'a', link: 'l1', platform: 'linux', arch: 'amd64', package: '.deb', TufTaskID: null, TufSigned: false }],
    });
    await user.click(within(editor()).getByRole('button', { name: 'Sign 1 remaining artifact with TUF' }));
    expect(await screen.findByText('TUF artifacts publishing successfully started for version 1.0.1')).toBeInTheDocument();
    expect(lastCall('POST', '/tuf/v1/artifacts/publish').json).toEqual({ app_id: 'app-1', version: '1.0.1' });
    const history = JSON.parse(localStorage.getItem('tuf-history')!);
    expect(history).toHaveLength(2);
    expect(history[0]).toMatchObject({ operation: 'publish', status: 'pending', taskId: 'pub-1', timestamp: '2026-11-16T09:00:00Z' });
    const before = callsTo('GET', '/search').length;
    vi.advanceTimersByTime(5100);
    await waitFor(() => expect(callsTo('GET', '/search').length).toBeGreaterThan(before));
  });

  it('keeps an unsigned artifact unsigned while the server still reports it signed', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    tufApp();
    server.use(route('post', '/tuf/v1/artifacts/delete', () => HttpResponse.json({ data: { task_id: 'unsign-2' } })));
    const { user, queryClient } = await openEditor({
      Artifacts: [{ ID: 'a', link: 'l1', platform: 'linux', arch: 'amd64', package: '.deb', TufTaskID: 't', TufSigned: true }],
    });
    expect(within(editor()).getByText('signed')).toBeInTheDocument();
    // Opening the editor schedules a 100ms sync from the initial fetch; let it settle like a real click would.
    vi.advanceTimersByTime(150);
    await user.click(within(editor()).getByRole('button', { name: 'Unsign artifact from TUF' }));
    expect(await within(editor()).findByText('unsigned')).toBeInTheDocument();
    const appsUpdatedAt = () =>
      Math.max(0, ...queryClient.getQueryCache().findAll({ queryKey: ['apps'] }).map((q) => q.state.dataUpdatedAt));
    const before = appsUpdatedAt();
    vi.advanceTimersByTime(2000);
    // The request reaching MSW is not enough: wait until the stale "signed" response is in the cache.
    await waitFor(() => expect(appsUpdatedAt()).toBeGreaterThan(before));
    const cached = queryClient.getQueryCache().findAll({ queryKey: ['apps'] }).map((q) => JSON.stringify(q.state.data));
    expect(cached.some((d) => d.includes('"TufSigned":true'))).toBe(true);
    vi.advanceTimersByTime(150);
    await new Promise((r) => setTimeout(r, 50));
    expect(within(editor()).getByText('unsigned')).toBeInTheDocument();
  });

  it('records a failed unsign and shows the server error', async () => {
    tufApp();
    server.use(route('post', '/tuf/v1/artifacts/delete', () => HttpResponse.json({ error: 'signer offline' }, { status: 503 })));
    const { user } = await openEditor({
      Artifacts: [{ ID: 'a', link: 'l1', platform: 'linux', arch: 'amd64', package: '.deb', TufTaskID: 't', TufSigned: true }],
    });
    await user.click(within(editor()).getByRole('button', { name: 'Unsign artifact from TUF' }));
    expect(await screen.findByText('signer offline')).toBeInTheDocument();
    expect(JSON.parse(localStorage.getItem('tuf-history')!)[0]).toMatchObject({ operation: 'unsign', status: 'failed', version: '1.0.1' });
    expect(within(editor()).getByText('signed')).toBeInTheDocument();
  });
  const saveWithLinuxFile = async (user: UserEvent) => {
    await user.upload(fileInput(), file('extra.deb', 'x'.repeat(2048)));
    await pick(user, 'Platform', 'linux');
    await pick(user, 'Architecture', 'amd64');
    await user.click(screen.getByRole('button', { name: 'Save changes' }));
  };

  it('shows the progress of added files and cancels them as cancelled, not failed', async () => {
    const upload = captureUpload();
    server.use(heldRoute('/apps/update', { updatedResult: { Updated: true } }).handler);
    const { user } = await openEditor();
    await saveWithLinuxFile(user);
    await waitFor(() => expect(upload.report).toBeDefined());

    upload.report!(512, 2048);
    expect(screen.getByRole('progressbar', { name: 'Upload progress' })).toHaveAttribute('aria-valuenow', '25');
    expect(screen.getByText('512 B of 2.0 KB')).toBeInTheDocument();
    expect(screen.getByText('Uploading…')).toBeInTheDocument();

    await user.click(within(editor()).getByRole('button', { name: 'Cancel upload' }));
    expect(await screen.findByText('Upload cancelled. Nothing was saved, the version is unchanged.')).toBeInTheDocument();
    expect(upload.signal!.aborted).toBe(true);
    expect(screen.queryByText('Failed to update')).toBeNull();
    expect(screen.queryByRole('progressbar')).toBeNull();
    expect(screen.getByRole('heading', { name: 'Edit version 1.0.1' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Save changes' })).toBeEnabled();
  });

  it('keeps Cancel disabled while the server stores added files, then closes and refreshes', async () => {
    const upload = captureUpload();
    const { handler, release } = heldRoute('/apps/update', { updatedResult: { Updated: true } });
    server.use(handler);
    const { user } = await openEditor();
    await saveWithLinuxFile(user);
    await waitFor(() => expect(upload.report).toBeDefined());

    upload.report!(2048, 2048);
    expect(screen.getByText('All files sent, the server is storing them…')).toBeInTheDocument();
    expect(within(editor()).getByRole('button', { name: 'Cancel' })).toBeDisabled();

    const searches = callsTo('GET', '/search').length;
    release();
    await waitFor(() => expect(screen.queryByRole('heading', { name: 'Edit version 1.0.1' })).toBeNull());
    expect(callsTo('GET', '/search').length).toBeGreaterThan(searches);
    expect(lastCall('POST', '/apps/update').files).toEqual(['file:extra.deb']);
    expect(upload.signal!.aborted).toBe(false);
  });
});
