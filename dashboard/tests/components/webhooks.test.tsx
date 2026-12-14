import { beforeEach, describe, expect, it, onTestFinished, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import { HttpResponse } from 'msw';
import { server } from '../msw';
import { renderWithProviders } from '../render';
import { callsTo, db, lastCall, now, route, useFakeApi, version } from '../fakeApi';
import { HomePage } from '@/pages/HomePage';

const renderPage = () => renderWithProviders(<HomePage />, { route: '/applications/alpha', path: '/applications/:appName' });

const renderApp = async () => {
  const rendered = renderPage();
  await rendered.user.click(await screen.findByRole('button', { name: /^Webhooks/ }));
  return rendered;
};

const genericHook = {
  id: 'wh-1',
  app_id: 'app-1',
  name: 'CI receiver',
  url: 'https://ci.example.com/hooks/faynosync',
  format: 'generic',
  events: ['version.published', 'version.deleted'],
  enabled: true,
  secret_prefix: 'whsec_1234abcd',
  created_by: 'admin',
  created_at: now,
  updated_at: now,
  last_delivery: { status: 'succeeded', at: now, status_code: 200 },
};

const discordHook = {
  id: 'wh-2',
  app_id: 'app-1',
  name: 'releases',
  url: 'https://discord.com/api/webhooks/1/***',
  format: 'discord',
  events: ['version.published'],
  enabled: false,
  created_by: 'admin',
  created_at: now,
  updated_at: now,
};

const slackBotHook = {
  id: 'wh-3',
  app_id: 'app-1',
  name: 'slack releases',
  url: '',
  channel: '#releases',
  format: 'slack_bot',
  events: ['version.uploaded', 'version.published'],
  enabled: true,
  created_by: 'admin',
  created_at: now,
  updated_at: now,
};

const slackConfigured = {
  configured: true,
  team_id: 'T1',
  team_name: 'Acme',
  bot_user_id: 'U1',
  bot_user_name: 'faynosync',
  default_channel: '#general',
  updated_at: now,
  updated_by: 'admin',
};

const delivery = (id: string, overrides: Record<string, unknown> = {}) => ({
  id,
  webhook_id: 'wh-1',
  event: 'version.published',
  status: 'succeeded',
  attempts: 1,
  attempt_log: [{ at: now, status_code: 200, duration_ms: 12 }],
  created_at: now,
  finished_at: now,
  payload: { payload_version: 1, delivery_id: id, event: 'version.published', data: { version: { version: '1.0.1' } } },
  ...overrides,
});

const withWebhooks = (...webhooks: Record<string, unknown>[]) =>
  server.use(route('get', '/webhooks', () => HttpResponse.json({ webhooks })));

const rowOf = (name: string) =>
  screen.getAllByRole('listitem').find((row) => within(row).queryByText(name)) as HTMLElement;

beforeEach(() => {
  useFakeApi();
  db.versions = [version('1')];
});

describe('webhooks section', () => {
  it('starts collapsed with a summary that counts failing webhooks', async () => {
    withWebhooks(
      genericHook,
      { ...discordHook, last_delivery: { status: 'failed', at: now, status_code: 404 } },
      { ...slackBotHook, problem: 'webhook URL cannot be read' },
    );
    const { user } = renderPage();
    const header = await screen.findByRole('button', { name: 'Webhooks 3 webhooks 2 failing' });
    expect(header).toHaveAttribute('aria-expanded', 'false');
    expect(screen.queryByText('CI receiver')).toBeNull();
    expect(screen.getByRole('button', { name: 'Add webhook' })).toBeInTheDocument();

    await user.click(header);
    expect(header).toHaveAttribute('aria-expanded', 'true');
    expect(screen.getByText('CI receiver')).toBeInTheDocument();
    await user.click(header);
    expect(screen.queryByText('CI receiver')).toBeNull();
  });

  it('summarises a single webhook', async () => {
    withWebhooks(genericHook);
    renderPage();
    expect(await screen.findByRole('button', { name: 'Webhooks 1 webhook' })).toBeInTheDocument();
  });

  it('says there are no webhooks while collapsed', async () => {
    renderPage();
    expect(await screen.findByRole('button', { name: 'Webhooks none' })).toBeInTheDocument();
  });

  it('shows the empty state for the selected app', async () => {
    await renderApp();
    expect(await screen.findByText(/No webhooks\./)).toBeInTheDocument();
    expect(lastCall('GET', '/webhooks').query.get('app_id')).toBe('app-1');
  });

  it('is hidden from users who may not edit the app', async () => {
    server.use(route('get', '/webhooks', () => HttpResponse.json({ error: 'forbidden' }, { status: 403 })));
    renderPage();
    await screen.findByTitle('Version 1.0.1');
    await waitFor(() => expect(callsTo('GET', '/webhooks')).toHaveLength(1));
    await waitFor(() => expect(screen.queryByRole('button', { name: 'Add webhook' })).toBeNull());
    expect(screen.queryByText('Webhooks')).toBeNull();
  });

  it('lists webhooks with their format, state and last delivery', async () => {
    withWebhooks(genericHook, discordHook);
    await renderApp();
    await screen.findByText('CI receiver');

    const generic = rowOf('CI receiver');
    expect(within(generic).getByText('Generic')).toBeInTheDocument();
    expect(within(generic).getByText('https://ci.example.com/hooks/faynosync')).toBeInTheDocument();
    expect(within(generic).getByText('2 events')).toBeInTheDocument();
    expect(within(generic).getByText(/Succeeded \(HTTP 200\)/)).toBeInTheDocument();
    expect(within(generic).getByRole('button', { name: 'Rotate secret' })).toBeInTheDocument();

    const discord = rowOf('releases');
    expect(within(discord).getByText('Discord')).toBeInTheDocument();
    expect(within(discord).getByText('Disabled')).toBeInTheDocument();
    expect(within(discord).getByText('https://discord.com/api/webhooks/1/***')).toBeInTheDocument();
    expect(within(discord).getByText('No deliveries yet')).toBeInTheDocument();
    expect(within(discord).queryByRole('button', { name: 'Rotate secret' })).toBeNull();
  });
});

describe('add webhook', () => {
  it('creates a generic webhook and shows its secret once', async () => {
    server.use(
      route('post', '/webhooks', () =>
        HttpResponse.json({ webhook: { ...genericHook, id: 'wh-9', name: 'CI' }, secret: 'whsec_full_secret' }, { status: 201 }),
      ),
    );
    const { user } = await renderApp();
    await user.click(await screen.findByRole('button', { name: 'Add webhook' }));

    const dialog = screen.getByRole('dialog', { name: 'Add webhook' });
    await user.type(within(dialog).getByLabelText('Name'), 'CI');
    await user.click(within(dialog).getByRole('button', { name: 'Generic' }));
    await user.type(within(dialog).getByLabelText('URL'), 'https://ci.example.com/hook');
    expect(within(dialog).getByRole('checkbox', { name: /^Version published/ })).toBeChecked();
    await user.click(within(dialog).getByRole('checkbox', { name: /^New report group/ }));
    await user.click(within(dialog).getByRole('button', { name: 'Add webhook' }));

    expect(await screen.findByText('whsec_full_secret')).toBeInTheDocument();
    expect(screen.getByRole('dialog', { name: 'Signing secret' })).toBeInTheDocument();
    expect(screen.queryByText('The previous secret has stopped working.')).toBeNull();
    expect(lastCall('POST', '/webhooks').json).toEqual({
      app_id: 'app-1',
      name: 'CI',
      url: 'https://ci.example.com/hook',
      format: 'generic',
      events: ['version.published', 'report_group.created'],
      enabled: true,
    });
    await waitFor(() => expect(callsTo('GET', '/webhooks')).toHaveLength(2));
  });

  it('creates a discord webhook without a secret', async () => {
    server.use(route('post', '/webhooks', () => HttpResponse.json({ webhook: discordHook }, { status: 201 })));
    const { user } = await renderApp();
    await user.click(await screen.findByRole('button', { name: 'Add webhook' }));
    const dialog = screen.getByRole('dialog', { name: 'Add webhook' });
    expect(within(dialog).getByRole('button', { name: 'Discord' })).toHaveAttribute('aria-pressed', 'true');
    await user.type(within(dialog).getByLabelText('Name'), 'releases');
    await user.type(within(dialog).getByLabelText('URL'), 'https://discord.com/api/webhooks/1/token');
    await user.click(within(dialog).getByRole('button', { name: 'Add webhook' }));

    expect(await screen.findByText('Webhook added')).toBeInTheDocument();
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(lastCall('POST', '/webhooks').json).toMatchObject({ format: 'discord', events: ['version.published'] });
  });

  it('validates the form before sending it', async () => {
    const { user } = await renderApp();
    await user.click(await screen.findByRole('button', { name: 'Add webhook' }));
    const dialog = screen.getByRole('dialog', { name: 'Add webhook' });
    const submit = within(dialog).getByRole('button', { name: 'Add webhook' });

    await user.click(submit);
    expect(within(dialog).getByRole('alert')).toHaveTextContent('Name is required');

    await user.type(within(dialog).getByLabelText('Name'), 'n');
    await user.click(submit);
    expect(within(dialog).getByRole('alert')).toHaveTextContent('URL is required');

    await user.type(within(dialog).getByLabelText('URL'), 'ftp://example.com/h');
    await user.click(submit);
    expect(within(dialog).getByRole('alert')).toHaveTextContent('URL must start with http:// or https://');

    await user.clear(within(dialog).getByLabelText('URL'));
    await user.type(within(dialog).getByLabelText('URL'), 'https://example.com/h');
    await user.click(within(dialog).getByRole('checkbox', { name: /^Version published/ }));
    await user.click(submit);
    expect(within(dialog).getByRole('alert')).toHaveTextContent('Select at least one event');

    expect(callsTo('POST', '/webhooks')).toHaveLength(0);
  });

  it('cannot be closed while the save is in flight', async () => {
    let finish = () => {};
    server.use(
      route('post', '/webhooks', async () => {
        await new Promise<void>((resolve) => {
          finish = () => resolve();
        });
        return HttpResponse.json({ webhook: discordHook }, { status: 201 });
      }),
    );
    const { user } = await renderApp();
    await user.click(await screen.findByRole('button', { name: 'Add webhook' }));
    const dialog = screen.getByRole('dialog', { name: 'Add webhook' });
    await user.type(within(dialog).getByLabelText('Name'), 'releases');
    await user.type(within(dialog).getByLabelText('URL'), 'https://discord.com/api/webhooks/1/token');
    await user.click(within(dialog).getByRole('button', { name: 'Add webhook' }));

    await waitFor(() => expect(callsTo('POST', '/webhooks')).toHaveLength(1));
    expect(within(dialog).getByRole('button', { name: 'Cancel' })).toBeDisabled();
    await user.keyboard('{Escape}');
    await user.click(within(dialog).getByRole('button', { name: 'Close' }));
    expect(screen.getByRole('dialog', { name: 'Add webhook' })).toBeInTheDocument();

    finish();
    expect(await screen.findByText('Webhook added')).toBeInTheDocument();
    expect(screen.queryByRole('dialog')).toBeNull();
  });

  it('keeps the form open with the server error', async () => {
    server.use(
      route('post', '/webhooks', () => HttpResponse.json({ error: 'destination address is not allowed' }, { status: 400 })),
    );
    const { user } = await renderApp();
    await user.click(await screen.findByRole('button', { name: 'Add webhook' }));
    const dialog = screen.getByRole('dialog', { name: 'Add webhook' });
    await user.type(within(dialog).getByLabelText('Name'), 'local');
    await user.type(within(dialog).getByLabelText('URL'), 'http://10.0.0.1/hook');
    await user.click(within(dialog).getByRole('button', { name: 'Add webhook' }));

    expect(await within(dialog).findByRole('alert')).toHaveTextContent('destination address is not allowed');
    expect(screen.getByRole('dialog', { name: 'Add webhook' })).toBeInTheDocument();
  });
});

describe('slack bot webhooks', () => {
  const openSlackBot = async () => {
    const { user } = await renderApp();
    await user.click(await screen.findByRole('button', { name: 'Add webhook' }));
    const dialog = screen.getByRole('dialog', { name: 'Add webhook' });
    await user.click(within(dialog).getByRole('button', { name: 'Slack' }));
    await user.click(within(dialog).getByRole('button', { name: 'Bot (token from Settings)' }));
    return { user, dialog };
  };

  it('says why a webhook cannot deliver', async () => {
    const problem = 'webhook URL: a stored secret cannot be decrypted with SECRETS_ENCRYPTION_KEY; edit the webhook and enter the URL again';
    withWebhooks({ ...discordHook, url: '', problem }, slackBotHook);
    await renderApp();
    await screen.findByText('slack releases');
    expect(within(rowOf(discordHook.name)).getByText(problem)).toBeInTheDocument();
    expect(within(rowOf('slack releases')).queryByText(problem)).toBeNull();
  });

  it('lists a slack bot webhook with its channel', async () => {
    withWebhooks(slackBotHook);
    await renderApp();
    await screen.findByText('slack releases');
    const row = rowOf('slack releases');
    expect(within(row).getByText('Slack bot')).toBeInTheDocument();
    expect(within(row).getByText('#releases')).toBeInTheDocument();
  });

  it('offers version.uploaded only to formats that edit their message', async () => {
    server.use(route('post', '/webhooks', () => HttpResponse.json({ webhook: discordHook }, { status: 201 })));
    const { user } = await renderApp();
    await user.click(await screen.findByRole('button', { name: 'Add webhook' }));
    const dialog = screen.getByRole('dialog', { name: 'Add webhook' });
    await user.click(within(dialog).getByRole('checkbox', { name: /^Version uploaded/ }));

    await user.click(within(dialog).getByRole('button', { name: 'Slack' }));
    expect(within(dialog).getByRole('button', { name: 'Incoming webhook' })).toHaveAttribute('aria-pressed', 'true');
    expect(within(dialog).queryByRole('checkbox', { name: /^Version uploaded/ })).toBeNull();
    await user.type(within(dialog).getByLabelText('Name'), 'slack');
    await user.type(within(dialog).getByLabelText('URL'), 'https://hooks.slack.com/services/T/B/x');
    await user.click(within(dialog).getByRole('button', { name: 'Add webhook' }));

    await screen.findByText('Webhook added');
    expect(lastCall('POST', '/webhooks').json).toMatchObject({ format: 'slack', events: ['version.published'] });
    expect(callsTo('GET', '/settings/slack')).toHaveLength(0);
  });

  it('creates a slack bot webhook in the default channel', async () => {
    server.use(
      route('get', '/settings/slack', () => HttpResponse.json(slackConfigured)),
      route('post', '/webhooks', () => HttpResponse.json({ webhook: slackBotHook }, { status: 201 })),
    );
    const { user, dialog } = await openSlackBot();
    expect(within(dialog).queryByLabelText('URL')).toBeNull();
    await waitFor(() => expect(within(dialog).getByLabelText('Channel')).toHaveValue('#general'));
    expect(within(dialog).queryByRole('note')).toBeNull();

    await user.type(within(dialog).getByLabelText('Name'), 'slack releases');
    await user.clear(within(dialog).getByLabelText('Channel'));
    await user.type(within(dialog).getByLabelText('Channel'), '#releases');
    await user.click(within(dialog).getByRole('checkbox', { name: /^Version uploaded/ }));
    await user.click(within(dialog).getByRole('button', { name: 'Add webhook' }));

    expect(await screen.findByText('Webhook added')).toBeInTheDocument();
    expect(screen.queryByRole('dialog', { name: 'Signing secret' })).toBeNull();
    expect(lastCall('POST', '/webhooks').json).toEqual({
      app_id: 'app-1',
      name: 'slack releases',
      format: 'slack_bot',
      channel: '#releases',
      events: ['version.uploaded', 'version.published'],
      enabled: true,
    });
  });

  it('points to Settings while the Slack bot is not configured', async () => {
    const { user, dialog } = await openSlackBot();
    const note = await within(dialog).findByRole('note');
    expect(note).toHaveTextContent('The Slack bot is not configured.');
    expect(within(note).getByRole('link', { name: 'Settings → Slack' })).toHaveAttribute('href', '/settings/slack');

    await user.type(within(dialog).getByLabelText('Name'), 'slack');
    await user.click(within(dialog).getByRole('button', { name: 'Add webhook' }));
    expect(within(dialog).getByRole('alert')).toHaveTextContent('Channel is required');
    expect(callsTo('POST', '/webhooks')).toHaveLength(0);
  });

  it('tells a team user the bot is the administrator\'s', async () => {
    server.use(route('get', '/settings/slack', () => HttpResponse.json({ error: 'forbidden' }, { status: 403 })));
    const { dialog } = await openSlackBot();
    expect(await within(dialog).findByText('Posts with the Slack bot your administrator set up in Settings.')).toBeInTheDocument();
    expect(within(dialog).queryByRole('note')).toBeNull();
    expect(within(dialog).getByLabelText('Channel')).toHaveValue('');
  });

  it('edits the channel of a slack bot webhook', async () => {
    withWebhooks(slackBotHook);
    server.use(
      route('get', '/settings/slack', () => HttpResponse.json(slackConfigured)),
      route('patch', '/webhooks/wh-3', () => HttpResponse.json({ webhook: slackBotHook })),
    );
    const { user } = await renderApp();
    await screen.findByText('slack releases');
    await user.click(within(rowOf('slack releases')).getByRole('button', { name: 'Edit webhook' }));

    const dialog = screen.getByRole('dialog', { name: 'Edit webhook' });
    expect(within(dialog).getByRole('button', { name: 'Bot (token from Settings)' })).toHaveAttribute('aria-pressed', 'true');
    expect(within(dialog).getByRole('button', { name: 'Incoming webhook' })).toBeDisabled();
    expect(within(dialog).queryByLabelText('URL')).toBeNull();
    expect(within(dialog).getByLabelText('Channel')).toHaveValue('#releases');
    expect(within(dialog).getByRole('checkbox', { name: /^Version uploaded/ })).toBeChecked();

    await user.clear(within(dialog).getByLabelText('Channel'));
    await user.type(within(dialog).getByLabelText('Channel'), 'C0123ABC');
    await user.click(within(dialog).getByRole('button', { name: 'Save' }));

    expect(await screen.findByText('Webhook saved')).toBeInTheDocument();
    expect(lastCall('PATCH', '/webhooks/wh-3').json).toEqual({ channel: 'C0123ABC' });
  });
});

describe('edit webhook', () => {
  it('sends only the changed fields and keeps a masked URL', async () => {
    withWebhooks(genericHook, discordHook);
    server.use(route('patch', '/webhooks/wh-2', () => HttpResponse.json({ webhook: { ...discordHook, name: '#releases' } })));
    const { user } = await renderApp();
    await screen.findByText('releases');
    await user.click(within(rowOf('releases')).getByRole('button', { name: 'Edit webhook' }));

    const dialog = screen.getByRole('dialog', { name: 'Edit webhook' });
    expect(within(dialog).getByLabelText('URL')).toHaveValue('');
    expect(within(dialog).getByText('https://discord.com/api/webhooks/1/***')).toBeInTheDocument();
    expect(within(dialog).getByRole('button', { name: 'Discord' })).toBeDisabled();

    await user.clear(within(dialog).getByLabelText('Name'));
    await user.type(within(dialog).getByLabelText('Name'), '#releases');
    await user.click(within(dialog).getByRole('checkbox', { name: /^Enabled/ }));
    await user.click(within(dialog).getByRole('button', { name: 'Save' }));

    expect(await screen.findByText('Webhook saved')).toBeInTheDocument();
    expect(lastCall('PATCH', '/webhooks/wh-2').json).toEqual({ name: '#releases', enabled: true });
  });

  it('saves other changes of a webhook whose URL cannot be read', async () => {
    const problem = 'webhook URL: a stored secret cannot be decrypted with SECRETS_ENCRYPTION_KEY; edit the webhook and enter the URL again';
    withWebhooks({ ...genericHook, url: '', problem });
    server.use(
      route('patch', '/webhooks/wh-1', () => HttpResponse.json({ webhook: { ...genericHook, url: '', problem, enabled: false } })),
    );
    const { user } = await renderApp();
    await screen.findByText('CI receiver');
    await user.click(within(rowOf('CI receiver')).getByRole('button', { name: 'Edit webhook' }));
    const dialog = screen.getByRole('dialog', { name: 'Edit webhook' });
    expect(within(dialog).getByLabelText('URL')).toHaveAttribute('placeholder', 'Leave empty to keep the current URL');

    await user.click(within(dialog).getByRole('checkbox', { name: /^Enabled/ }));
    await user.click(within(dialog).getByRole('button', { name: 'Save' }));

    expect(await screen.findByText('Webhook saved')).toBeInTheDocument();
    expect(lastCall('PATCH', '/webhooks/wh-1').json).toEqual({ enabled: false });
  });

  it('prefills the URL of a generic webhook and closes without a request when nothing changed', async () => {
    withWebhooks(genericHook);
    const { user } = await renderApp();
    await screen.findByText('CI receiver');
    await user.click(within(rowOf('CI receiver')).getByRole('button', { name: 'Edit webhook' }));
    const dialog = screen.getByRole('dialog', { name: 'Edit webhook' });
    expect(within(dialog).getByLabelText('URL')).toHaveValue('https://ci.example.com/hooks/faynosync');
    expect(within(dialog).getByRole('checkbox', { name: /^Version deleted/ })).toBeChecked();

    await user.click(within(dialog).getByRole('button', { name: 'Save' }));
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(callsTo('PATCH', '/webhooks/wh-1')).toHaveLength(0);
  });
});

describe('webhook actions', () => {
  beforeEach(() => withWebhooks(genericHook));

  it('sends a test delivery and reports success', async () => {
    server.use(
      route('post', '/webhooks/wh-1/test', () =>
        HttpResponse.json({ delivery: delivery('d-1', { event: 'ping', attempt_log: [{ at: now, status_code: 204, duration_ms: 5 }] }) }),
      ),
    );
    const { user } = await renderApp();
    await screen.findByText('CI receiver');
    await user.click(within(rowOf('CI receiver')).getByRole('button', { name: 'Send test' }));
    expect(await screen.findByText('Test delivered (HTTP 204)')).toBeInTheDocument();
    expect(callsTo('POST', '/webhooks/wh-1/test')).toHaveLength(1);
  });

  it('reports a failed test delivery', async () => {
    server.use(
      route('post', '/webhooks/wh-1/test', () =>
        HttpResponse.json({
          delivery: delivery('d-2', {
            event: 'ping',
            status: 'failed',
            attempt_log: [{ at: now, duration_ms: 1, error: 'destination address is not allowed' }],
          }),
        }),
      ),
    );
    const { user } = await renderApp();
    await screen.findByText('CI receiver');
    await user.click(within(rowOf('CI receiver')).getByRole('button', { name: 'Send test' }));
    expect(await screen.findByText('Test failed: destination address is not allowed')).toBeInTheDocument();
  });

  it('rotates the secret only after confirmation', async () => {
    const confirm = vi.spyOn(window, 'confirm').mockReturnValueOnce(false).mockReturnValueOnce(true);
    server.use(route('post', '/webhooks/wh-1/secret', () => HttpResponse.json({ webhook: genericHook, secret: 'whsec_rotated' })));
    const { user } = await renderApp();
    await screen.findByText('CI receiver');
    await user.click(within(rowOf('CI receiver')).getByRole('button', { name: 'Rotate secret' }));
    expect(callsTo('POST', '/webhooks/wh-1/secret')).toHaveLength(0);

    await user.click(within(rowOf('CI receiver')).getByRole('button', { name: 'Rotate secret' }));
    expect(await screen.findByText('whsec_rotated')).toBeInTheDocument();
    expect(screen.getByText('The previous secret has stopped working.')).toBeInTheDocument();
    expect(confirm).toHaveBeenCalledTimes(2);
  });

  it('copies the revealed secret', async () => {
    Object.defineProperty(window, 'isSecureContext', { value: true, configurable: true });
    onTestFinished(() => {
      Reflect.deleteProperty(window, 'isSecureContext');
    });
    vi.spyOn(window, 'confirm').mockReturnValue(true);
    server.use(route('post', '/webhooks/wh-1/secret', () => HttpResponse.json({ webhook: genericHook, secret: 'whsec_rotated' })));
    const { user } = await renderApp();
    await screen.findByText('CI receiver');
    await user.click(within(rowOf('CI receiver')).getByRole('button', { name: 'Rotate secret' }));
    await screen.findByText('whsec_rotated');
    const writeText = vi.spyOn(navigator.clipboard, 'writeText');
    await user.click(screen.getByRole('button', { name: 'Copy secret' }));
    expect(writeText).toHaveBeenCalledWith('whsec_rotated');
    expect(await screen.findByRole('button', { name: 'Copied' })).toBeInTheDocument();
  });

  it('deletes after confirmation', async () => {
    vi.spyOn(window, 'confirm').mockReturnValue(true);
    server.use(route('delete', '/webhooks/wh-1', () => HttpResponse.json({ deleted: true })));
    const { user } = await renderApp();
    await screen.findByText('CI receiver');
    await user.click(within(rowOf('CI receiver')).getByRole('button', { name: 'Delete webhook' }));
    expect(await screen.findByText('Webhook deleted')).toBeInTheDocument();
    expect(callsTo('DELETE', '/webhooks/wh-1')).toHaveLength(1);
  });

  it('shows the error of a failed delete', async () => {
    vi.spyOn(window, 'confirm').mockReturnValue(true);
    server.use(route('delete', '/webhooks/wh-1', () => HttpResponse.json({ error: 'webhook not found' }, { status: 404 })));
    const { user } = await renderApp();
    await screen.findByText('CI receiver');
    await user.click(within(rowOf('CI receiver')).getByRole('button', { name: 'Delete webhook' }));
    expect(await screen.findByText('webhook not found')).toBeInTheDocument();
  });
});

describe('delivery log', () => {
  beforeEach(() => withWebhooks(genericHook));

  it('lists deliveries, filters by status, pages and shows details', async () => {
    server.use(
      route('get', '/webhooks/wh-1/deliveries', ({ request }) => {
        const url = new URL(request.url);
        if (url.searchParams.get('status') === 'failed') {
          return HttpResponse.json({ items: [], total: 0, page: 1, limit: 20 });
        }
        const page = Number(url.searchParams.get('page'));
        return HttpResponse.json({
          items:
            page === 1
              ? [
                  delivery('d-retry', {
                    status: 'pending',
                    attempts: 2,
                    next_attempt_at: now,
                    finished_at: undefined,
                    attempt_log: [
                      { at: now, status_code: 503, duration_ms: 30, error: 'unexpected status 503', response_snippet: 'busy' },
                      { at: now, duration_ms: 10000, error: 'context deadline exceeded' },
                    ],
                  }),
                  delivery('d-ok'),
                ]
              : [delivery('d-old', { event: 'version.deleted' })],
          total: 21,
          page,
          limit: 20,
        });
      }),
    );
    const { user } = await renderApp();
    await screen.findByText('CI receiver');
    await user.click(within(rowOf('CI receiver')).getByRole('button', { name: 'Delivery log' }));

    const dialog = screen.getByRole('dialog', { name: 'Delivery log' });
    const rows = await within(dialog).findAllByRole('listitem');
    expect(rows).toHaveLength(2);
    expect(within(rows[0]).getByText('Pending')).toBeInTheDocument();
    expect(within(rows[0]).getByText('2 attempts')).toBeInTheDocument();
    expect(within(rows[0]).getByText('context deadline exceeded')).toBeInTheDocument();
    expect(within(rows[0]).getByText(/Next attempt/)).toBeInTheDocument();
    expect(lastCall('GET', '/webhooks/wh-1/deliveries').query.get('limit')).toBe('20');
    expect(lastCall('GET', '/webhooks/wh-1/deliveries').query.get('status')).toBeNull();

    await user.click(within(rows[0]).getByRole('button', { name: 'Details' }));
    expect(within(rows[0]).getByText('busy')).toBeInTheDocument();
    expect(within(rows[0]).getByText(/"delivery_id": "d-retry"/)).toBeInTheDocument();

    expect(within(dialog).getByText('Page 1 of 2')).toBeInTheDocument();
    await user.click(within(dialog).getByRole('button', { name: 'Next' }));
    expect(await within(dialog).findByText('version.deleted')).toBeInTheDocument();
    expect(lastCall('GET', '/webhooks/wh-1/deliveries').query.get('page')).toBe('2');

    await user.click(within(dialog).getByRole('button', { name: 'Failed' }));
    expect(await within(dialog).findByText('No deliveries yet.')).toBeInTheDocument();
    const filtered = lastCall('GET', '/webhooks/wh-1/deliveries').query;
    expect(filtered.get('status')).toBe('failed');
    expect(filtered.get('page')).toBe('1');
  });

  it('goes back to the last page when a refresh finds fewer pages', async () => {
    let total = 21;
    server.use(
      route('get', '/webhooks/wh-1/deliveries', ({ request }) => {
        const page = Number(new URL(request.url).searchParams.get('page'));
        const items = page === 1 ? [delivery('d-new')] : total > 20 ? [delivery('d-old', { event: 'version.deleted' })] : [];
        return HttpResponse.json({ items, total, page, limit: 20 });
      }),
    );
    const { user } = await renderApp();
    await screen.findByText('CI receiver');
    await user.click(within(rowOf('CI receiver')).getByRole('button', { name: 'Delivery log' }));
    const dialog = screen.getByRole('dialog', { name: 'Delivery log' });
    await user.click(await within(dialog).findByRole('button', { name: 'Next' }));
    expect(await within(dialog).findByText('version.deleted')).toBeInTheDocument();

    total = 20;
    await user.click(within(dialog).getByRole('button', { name: 'Refresh' }));
    expect(await within(dialog).findByText('version.published')).toBeInTheDocument();
    await waitFor(() => expect(lastCall('GET', '/webhooks/wh-1/deliveries').query.get('page')).toBe('1'));
  });
});
