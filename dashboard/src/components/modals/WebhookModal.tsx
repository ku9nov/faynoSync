import React, { useId, useState } from 'react';
import { Link } from 'react-router-dom';
import { BaseModal } from '@/components/common/BaseModal';
import { FlagCheckbox } from '@/components/common/FlagCheckbox';
import { apiErrorMessage } from '@/config/axios';
import {
  WEBHOOK_FORMATS,
  Webhook,
  WebhookFormat,
  WebhookInput,
  WebhookUpdate,
  eventsFor,
} from '@/hooks/use-query/useWebhooksQuery';
import { useSlackSettingsQuery } from '@/hooks/use-query/useSlackSettingsQuery';
import {
  BTN_GHOST,
  BTN_PRIMARY,
  FIELD_INPUT,
  FIELD_LABEL,
  NOTE_WARNING,
  SEGMENTED_GROUP,
  segmentedButton,
} from '@/components/common/ui';

interface WebhookModalProps {
  webhook?: Webhook;
  onClose: () => void;
  onCreate: (input: WebhookInput) => Promise<void>;
  onUpdate: (webhook: Webhook, update: WebhookUpdate) => Promise<void>;
}

const sameEvents = (a: string[], b: string[]) => a.length === b.length && a.every((event) => b.includes(event));

const SLACK_MODES = [
  { id: 'slack', label: 'Incoming webhook' },
  { id: 'slack_bot', label: 'Bot (token from Settings)' },
] as const;

const formatHint = (format: WebhookFormat) => {
  switch (format) {
    case 'generic':
      return 'JSON payload signed with HMAC-SHA256. The signing secret is shown once after saving.';
    case 'discord':
      return 'A ready-made Discord message for an incoming webhook URL. Each version gets one message, edited as the version changes.';
    case 'slack':
      return 'A ready-made Slack message for an incoming webhook URL. Slack cannot edit these, so every event posts a new message.';
    default:
      return 'Posts with the Slack bot token from Settings. Each version gets one message, edited as the version changes.';
  }
};

export const WebhookModal: React.FC<WebhookModalProps> = ({ webhook, onClose, onCreate, onUpdate }) => {
  const isEdit = webhook !== undefined;
  // Chat webhook URLs come back masked; the real one is only sent again when it is replaced.
  const urlMasked = webhook !== undefined && webhook.format !== 'generic';
  // A URL the server cannot decrypt comes back empty; it stays stored until a new one is entered.
  const urlKept = urlMasked || webhook?.url === '';
  const [name, setName] = useState(webhook?.name ?? '');
  const [format, setFormat] = useState<WebhookFormat>(webhook?.format ?? 'discord');
  const [url, setUrl] = useState(webhook && !urlMasked ? webhook.url : '');
  // null until edited, so a new bot webhook starts with the default channel once it has loaded.
  const [channel, setChannel] = useState<string | null>(webhook?.channel ?? null);
  const [events, setEvents] = useState<string[]>(webhook?.events ?? ['version.published']);
  const [enabled, setEnabled] = useState(webhook?.enabled ?? true);
  const [error, setError] = useState<string | null>(null);
  const [isSaving, setIsSaving] = useState(false);
  const nameId = useId();
  const urlId = useId();
  const channelId = useId();
  const isBot = format === 'slack_bot';
  const slack = useSlackSettingsQuery(isBot);
  const channelValue = channel ?? (isEdit ? '' : (slack.settings?.default_channel ?? ''));
  const availableEvents = eventsFor(format);

  const toggleEvent = (event: string, checked: boolean) =>
    setEvents((prev) => (checked ? [...prev, event] : prev.filter((e) => e !== event)));

  // Events the format cannot take stay ticked in the form but are never sent.
  const ordered = availableEvents.map((event) => event.id as string).filter((id) => events.includes(id));

  const validate = (): string | null => {
    if (!name.trim()) return 'Name is required';
    if (isBot) {
      if (!channelValue.trim()) return 'Channel is required';
    } else {
      const trimmedUrl = url.trim();
      if (!trimmedUrl && !urlKept) return 'URL is required';
      if (trimmedUrl && !/^https?:\/\//i.test(trimmedUrl)) return 'URL must start with http:// or https://';
    }
    if (ordered.length === 0) return 'Select at least one event';
    return null;
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const problem = validate();
    if (problem) {
      setError(problem);
      return;
    }
    setError(null);

    setIsSaving(true);
    try {
      if (webhook) {
        const update: WebhookUpdate = {};
        if (name.trim() !== webhook.name) update.name = name.trim();
        if (!isBot && url.trim() && url.trim() !== webhook.url) update.url = url.trim();
        if (isBot && channelValue.trim() !== (webhook.channel ?? '')) update.channel = channelValue.trim();
        if (!sameEvents(ordered, webhook.events)) update.events = ordered;
        if (enabled !== webhook.enabled) update.enabled = enabled;
        if (Object.keys(update).length === 0) {
          onClose();
          return;
        }
        await onUpdate(webhook, update);
      } else if (isBot) {
        await onCreate({ name: name.trim(), format, channel: channelValue.trim(), events: ordered, enabled });
      } else {
        await onCreate({ name: name.trim(), url: url.trim(), format, events: ordered, enabled });
      }
    } catch (err) {
      setError(apiErrorMessage(err, 'Failed to save the webhook'));
    } finally {
      setIsSaving(false);
    }
  };

  const placeholder = WEBHOOK_FORMATS.find((f) => f.id === format)?.placeholder;

  // A save in flight ends by closing the form, which would then close the next one opened.
  const close = () => {
    if (!isSaving) onClose();
  };

  return (
    <BaseModal
      title={isEdit ? 'Edit webhook' : 'Add webhook'}
      onClose={close}
      className="w-[640px] max-w-[95vw] max-h-[90vh] overflow-y-auto"
    >
      <form onSubmit={handleSubmit} noValidate>
        <div className="mb-4">
          <label htmlFor={nameId} className={FIELD_LABEL}>
            Name
          </label>
          <input
            id={nameId}
            type="text"
            value={name}
            maxLength={100}
            onChange={(e) => setName(e.target.value)}
            placeholder="e.g. #releases"
            className={FIELD_INPUT}
          />
        </div>

        <div className="mb-4">
          <span className={FIELD_LABEL}>Format</span>
          <span className={SEGMENTED_GROUP} role="group" aria-label="Format">
            {WEBHOOK_FORMATS.map((option, index) => {
              const active = format === option.id || (option.id === 'slack' && isBot);
              return (
                <button
                  key={option.id}
                  type="button"
                  disabled={isEdit}
                  aria-pressed={active}
                  onClick={() => !active && setFormat(option.id)}
                  className={`${segmentedButton(active, index > 0)} disabled:cursor-not-allowed`}
                >
                  {option.label}
                </button>
              );
            })}
          </span>
          {(format === 'slack' || isBot) && (
            <span className={`${SEGMENTED_GROUP} ml-2`} role="group" aria-label="Slack mode">
              {SLACK_MODES.map((mode, index) => (
                <button
                  key={mode.id}
                  type="button"
                  disabled={isEdit}
                  aria-pressed={format === mode.id}
                  onClick={() => setFormat(mode.id)}
                  className={`${segmentedButton(format === mode.id, index > 0)} disabled:cursor-not-allowed`}
                >
                  {mode.label}
                </button>
              ))}
            </span>
          )}
          <p className="mt-2 text-xs text-white/55">
            {isEdit ? 'The format cannot be changed. Create a new webhook for another format.' : formatHint(format)}
          </p>
        </div>

        {isBot ? (
          <div className="mb-4">
            {slack.settings && !slack.settings.configured && (
              <p className={`${NOTE_WARNING} mb-4`} role="note">
                <i className="fas fa-exclamation-triangle"></i>
                <span>
                  The Slack bot is not configured. Add its token in{' '}
                  <Link to="/settings/slack" className="underline">
                    Settings → Slack
                  </Link>{' '}
                  first.
                </span>
              </p>
            )}
            {slack.isForbidden && (
              <p className="mb-4 text-xs text-white/55">
                Posts with the Slack bot your administrator set up in Settings.
              </p>
            )}
            <label htmlFor={channelId} className={FIELD_LABEL}>
              Channel
            </label>
            <input
              id={channelId}
              type="text"
              value={channelValue}
              onChange={(e) => setChannel(e.target.value)}
              placeholder="#releases or C0123456789"
              className={`${FIELD_INPUT} font-mono text-sm`}
            />
            <p className="mt-2 text-xs text-white/55">
              A public channel name or a channel ID. Invite the bot to a private channel first.
            </p>
          </div>
        ) : (
          <div className="mb-4">
            <label htmlFor={urlId} className={FIELD_LABEL}>
              URL
            </label>
            <input
              id={urlId}
              type="url"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              placeholder={urlKept ? 'Leave empty to keep the current URL' : placeholder}
              className={`${FIELD_INPUT} font-mono text-sm`}
            />
            {urlMasked && (
              <p className="mt-2 break-all text-xs text-white/55">
                Current: <span className="font-mono">{webhook?.url}</span>
              </p>
            )}
          </div>
        )}

        <fieldset className="mb-4">
          <legend className={FIELD_LABEL}>Events</legend>
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            {availableEvents.map((event) => (
              <FlagCheckbox
                key={event.id}
                label={event.label}
                description={event.description}
                checked={events.includes(event.id)}
                onChange={(checked) => toggleEvent(event.id, checked)}
              />
            ))}
          </div>
        </fieldset>

        <div className="mb-6">
          <FlagCheckbox
            label="Enabled"
            description="A disabled webhook keeps its settings and log but gets no new deliveries."
            tone="green"
            checked={enabled}
            onChange={setEnabled}
          />
        </div>

        {error && (
          <p role="alert" className="mb-4 text-sm text-red-300">
            {error}
          </p>
        )}

        <div className="flex justify-end gap-2">
          <button type="button" onClick={close} disabled={isSaving} className={BTN_GHOST}>
            Cancel
          </button>
          <button type="submit" disabled={isSaving} className={BTN_PRIMARY}>
            {isSaving ? 'Saving...' : isEdit ? 'Save' : 'Add webhook'}
          </button>
        </div>
      </form>
    </BaseModal>
  );
};
