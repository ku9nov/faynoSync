import React, { useState } from 'react';
import { apiErrorMessage } from '@/config/axios';
import { useSlackSettingsQuery } from '@/hooks/use-query/useSlackSettingsQuery';
import { useToast } from '@/hooks/useToast';
import { BTN_DANGER, FIELD_INPUT } from '@/components/common/ui';

const BTN = 'bg-theme-button-primary text-theme-primary px-4 py-2 rounded-lg hover:bg-theme-button-primary-hover transition-colors duration-200 disabled:cursor-not-allowed disabled:opacity-60';

const formatDate = (value?: string) => {
  if (!value) return '-';
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? '-' : date.toLocaleString();
};

export const SlackSettings: React.FC = () => {
  const { settings, isLoading, isError, isForbidden, saveSettings, removeSettings } = useSlackSettingsQuery();
  const { toastSuccess, toastError } = useToast();
  const [token, setToken] = useState('');
  // null until edited, so the stored default channel shows once it has loaded.
  const [channel, setChannel] = useState<string | null>(null);
  const [isSaving, setIsSaving] = useState(false);
  const [isRemoving, setIsRemoving] = useState(false);

  if (isLoading) {
    return <p className="text-sm text-theme-primary opacity-70">Loading...</p>;
  }
  if (isForbidden) {
    return <p className="text-sm text-theme-primary opacity-70">Only an admin can manage the Slack settings.</p>;
  }
  if (isError || !settings) {
    return <p className="text-sm text-red-300">Failed to load the Slack settings</p>;
  }

  const channelValue = channel ?? settings.default_channel ?? '';

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmedToken = token.trim();
    if (!settings.configured && !trimmedToken) {
      toastError('Bot token is required');
      return;
    }
    setIsSaving(true);
    try {
      await saveSettings({ default_channel: channelValue.trim(), ...(trimmedToken && { token: trimmedToken }) });
      setToken('');
      setChannel(null);
      toastSuccess('Slack settings saved');
    } catch (err) {
      toastError(apiErrorMessage(err, 'Failed to save the Slack settings'));
    } finally {
      setIsSaving(false);
    }
  };

  const handleRemove = async () => {
    const confirmed = window.confirm(
      'Remove the Slack bot token? Slack bot webhooks stop delivering until a new token is saved.',
    );
    if (!confirmed) return;
    setIsRemoving(true);
    try {
      await removeSettings();
      setToken('');
      setChannel(null);
      toastSuccess('Slack bot removed');
    } catch (err) {
      toastError(apiErrorMessage(err, 'Failed to remove the Slack bot'));
    } finally {
      setIsRemoving(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="rounded-lg p-4 border border-theme-card-hover">
        <h2 className="text-lg font-semibold text-theme-primary mb-2">Slack bot</h2>
        {settings.configured ? (
          <div className="space-y-1 text-sm text-theme-primary">
            <p>
              Connected to <span className="font-semibold">{settings.team_name || settings.team_id}</span>
              {settings.bot_user_name && (
                <>
                  {' '}as <span className="font-semibold">@{settings.bot_user_name}</span>
                </>
              )}
            </p>
            <p className="opacity-70">
              Updated {formatDate(settings.updated_at)}
              {settings.updated_by && ` by ${settings.updated_by}`}
            </p>
            {settings.problem && (
              <p className="text-amber-300">
                {settings.problem}
              </p>
            )}
          </div>
        ) : (
          <p className="text-sm text-theme-primary opacity-80">
            Not configured. Slack bot webhooks cannot deliver until a token is saved.
          </p>
        )}
      </div>

      <form onSubmit={handleSave} noValidate className="rounded-lg p-4 border border-theme-card-hover">
        <p className="mb-4 text-sm text-theme-primary opacity-80">
          Create a Slack app with the <code>chat:write</code> bot scope, plus <code>chat:write.public</code> to post to
          public channels without inviting the bot, install it to your workspace and paste its Bot User OAuth Token. A
          private channel needs the bot invited. The token is checked with Slack and never shown again.
        </p>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div>
            <label htmlFor="slack-token" className="block text-sm text-theme-primary mb-2">
              Bot token
            </label>
            <input
              id="slack-token"
              type="password"
              autoComplete="off"
              value={token}
              onChange={(e) => setToken(e.target.value)}
              placeholder={settings.configured ? 'Leave empty to keep the current token' : 'xoxb-...'}
              className={`${FIELD_INPUT} font-mono text-sm`}
            />
          </div>
          <div>
            <label htmlFor="slack-default-channel" className="block text-sm text-theme-primary mb-2">
              Default channel
            </label>
            <input
              id="slack-default-channel"
              type="text"
              value={channelValue}
              onChange={(e) => setChannel(e.target.value)}
              placeholder="#releases or C0123456789"
              className={`${FIELD_INPUT} font-mono text-sm`}
            />
          </div>
        </div>
        <p className="mt-2 text-xs text-theme-primary opacity-70">
          New Slack bot webhooks start with the default channel; each webhook can post to its own.
        </p>
        <div className="mt-4 flex flex-col sm:flex-row gap-3">
          <button type="submit" disabled={isSaving || isRemoving} className={BTN}>
            <i className={`fas ${isSaving ? 'fa-spinner fa-spin' : 'fa-save'} mr-2`}></i>
            {isSaving ? 'Saving...' : 'Save'}
          </button>
          {settings.configured && (
            <button type="button" onClick={handleRemove} disabled={isSaving || isRemoving} className={BTN_DANGER}>
              <i className="fas fa-trash mr-2"></i>
              Remove
            </button>
          )}
        </div>
      </form>
    </div>
  );
};
