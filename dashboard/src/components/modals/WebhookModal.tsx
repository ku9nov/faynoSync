import React, { useId, useState } from 'react';
import { BaseModal } from '@/components/common/BaseModal';
import { FlagCheckbox } from '@/components/common/FlagCheckbox';
import { apiErrorMessage } from '@/config/axios';
import {
  WEBHOOK_EVENTS,
  WEBHOOK_FORMATS,
  Webhook,
  WebhookFormat,
  WebhookInput,
  WebhookUpdate,
} from '@/hooks/use-query/useWebhooksQuery';
import {
  BTN_GHOST,
  BTN_PRIMARY,
  FIELD_INPUT,
  FIELD_LABEL,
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

export const WebhookModal: React.FC<WebhookModalProps> = ({ webhook, onClose, onCreate, onUpdate }) => {
  const isEdit = webhook !== undefined;
  // Chat webhook URLs come back masked; the real one is only sent again when it is replaced.
  const urlMasked = webhook !== undefined && webhook.format !== 'generic';
  const [name, setName] = useState(webhook?.name ?? '');
  const [format, setFormat] = useState<WebhookFormat>(webhook?.format ?? 'discord');
  const [url, setUrl] = useState(webhook && !urlMasked ? webhook.url : '');
  const [events, setEvents] = useState<string[]>(webhook?.events ?? ['version.published']);
  const [enabled, setEnabled] = useState(webhook?.enabled ?? true);
  const [error, setError] = useState<string | null>(null);
  const [isSaving, setIsSaving] = useState(false);
  const nameId = useId();
  const urlId = useId();

  const toggleEvent = (event: string, checked: boolean) =>
    setEvents((prev) => (checked ? [...prev, event] : prev.filter((e) => e !== event)));

  const validate = (): string | null => {
    if (!name.trim()) return 'Name is required';
    const trimmedUrl = url.trim();
    if (!trimmedUrl && !urlMasked) return 'URL is required';
    if (trimmedUrl && !/^https?:\/\//i.test(trimmedUrl)) return 'URL must start with http:// or https://';
    if (events.length === 0) return 'Select at least one event';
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

    const ordered = WEBHOOK_EVENTS.map((event) => event.id as string).filter((id) => events.includes(id));
    setIsSaving(true);
    try {
      if (webhook) {
        const update: WebhookUpdate = {};
        if (name.trim() !== webhook.name) update.name = name.trim();
        if (url.trim() && url.trim() !== webhook.url) update.url = url.trim();
        if (!sameEvents(ordered, webhook.events)) update.events = ordered;
        if (enabled !== webhook.enabled) update.enabled = enabled;
        if (Object.keys(update).length === 0) {
          onClose();
          return;
        }
        await onUpdate(webhook, update);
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

  return (
    <BaseModal
      title={isEdit ? 'Edit webhook' : 'Add webhook'}
      onClose={onClose}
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
            {WEBHOOK_FORMATS.map((option, index) => (
              <button
                key={option.id}
                type="button"
                disabled={isEdit}
                aria-pressed={format === option.id}
                onClick={() => setFormat(option.id)}
                className={`${segmentedButton(format === option.id, index > 0)} disabled:cursor-not-allowed`}
              >
                {option.label}
              </button>
            ))}
          </span>
          <p className="mt-2 text-xs text-white/55">
            {isEdit
              ? 'The format cannot be changed. Create a new webhook for another format.'
              : format === 'generic'
                ? 'JSON payload signed with HMAC-SHA256. The signing secret is shown once after saving.'
                : `A ready-made ${format === 'discord' ? 'Discord' : 'Slack'} message for an incoming webhook URL.`}
          </p>
        </div>

        <div className="mb-4">
          <label htmlFor={urlId} className={FIELD_LABEL}>
            URL
          </label>
          <input
            id={urlId}
            type="url"
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            placeholder={urlMasked ? 'Leave empty to keep the current URL' : placeholder}
            className={`${FIELD_INPUT} font-mono text-sm`}
          />
          {urlMasked && (
            <p className="mt-2 break-all text-xs text-white/55">
              Current: <span className="font-mono">{webhook?.url}</span>
            </p>
          )}
        </div>

        <fieldset className="mb-4">
          <legend className={FIELD_LABEL}>Events</legend>
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            {WEBHOOK_EVENTS.map((event) => (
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
          <button type="button" onClick={onClose} className={BTN_GHOST}>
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
