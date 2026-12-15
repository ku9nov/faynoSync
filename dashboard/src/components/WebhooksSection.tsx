import React from 'react';
import { apiErrorMessage } from '@/config/axios';
import {
  Webhook,
  WebhookInput,
  WebhookUpdate,
  useWebhooksQuery,
  webhookFormatLabel,
} from '@/hooks/use-query/useWebhooksQuery';
import { useToast } from '@/hooks/useToast';
import { WebhookModal } from '@/components/modals/WebhookModal';
import { WebhookSecretModal } from '@/components/modals/WebhookSecretModal';
import { WebhookDeliveriesModal } from '@/components/modals/WebhookDeliveriesModal';
import { CollapsibleSection } from '@/components/common/CollapsibleSection';
import {
  ACTION_BUTTON,
  ACTION_GROUP,
  BTN_GHOST,
  DELIVERY_STATUS_STYLE,
  ROW,
  ROW_META,
  ROW_TITLE,
  STATUS_BADGE,
  STATUS_DOT,
  SUMMARY_BADGE,
} from '@/components/common/ui';

interface WebhooksSectionProps {
  appId: string;
  formatDate: (dateString: string) => string;
}

const ICON_BUTTON = `${ACTION_BUTTON} text-purple-300 hover:bg-purple-400/20 disabled:cursor-not-allowed disabled:opacity-50`;

export const WebhooksSection: React.FC<WebhooksSectionProps> = ({ appId, formatDate }) => {
  const { webhooks, isLoading, isError, isForbidden, createWebhook, updateWebhook, deleteWebhook, rotateSecret, sendTest } =
    useWebhooksQuery(appId);
  const { toastSuccess, toastError } = useToast();
  const [editing, setEditing] = React.useState<Webhook | 'new' | null>(null);
  const [revealed, setRevealed] = React.useState<{ secret: string; name: string; rotated: boolean } | null>(null);
  const [logOf, setLogOf] = React.useState<Webhook | null>(null);
  const [pendingId, setPendingId] = React.useState<string | null>(null);

  // Only users who may edit the app manage its webhooks.
  if (isForbidden) {
    return null;
  }

  const runFor = async (webhook: Webhook, action: () => Promise<void>, failure: string) => {
    if (pendingId !== null) return;
    setPendingId(webhook.id);
    try {
      await action();
    } catch (err) {
      toastError(apiErrorMessage(err, failure));
    } finally {
      setPendingId(null);
    }
  };

  const handleCreate = async (input: WebhookInput) => {
    const result = await createWebhook(input);
    setEditing(null);
    toastSuccess('Webhook added');
    if (result.secret) {
      setRevealed({ secret: result.secret, name: result.webhook.name, rotated: false });
    }
  };

  const handleUpdate = async (webhook: Webhook, update: WebhookUpdate) => {
    await updateWebhook(webhook.id, update);
    setEditing(null);
    toastSuccess('Webhook saved');
  };

  const handleTest = (webhook: Webhook) =>
    runFor(
      webhook,
      async () => {
        const delivery = await sendTest(webhook.id);
        const last = delivery.attempt_log[delivery.attempt_log.length - 1];
        if (delivery.status === 'succeeded') {
          toastSuccess(`Test delivered${last?.status_code ? ` (HTTP ${last.status_code})` : ''}`);
        } else {
          toastError(`Test failed: ${last?.error || (last?.status_code ? `HTTP ${last.status_code}` : 'no response')}`);
        }
      },
      'Failed to send the test delivery',
    );

  const handleRotate = (webhook: Webhook) => {
    const confirmed = window.confirm(
      `Rotate the signing secret of "${webhook.name}"? The current secret stops working immediately.`,
    );
    if (!confirmed) return;
    return runFor(
      webhook,
      async () => {
        const result = await rotateSecret(webhook.id);
        if (result.secret) {
          setRevealed({ secret: result.secret, name: webhook.name, rotated: true });
        }
      },
      'Failed to rotate the secret',
    );
  };

  const handleDelete = (webhook: Webhook) => {
    const confirmed = window.confirm(`Delete the webhook "${webhook.name}" and its delivery log?`);
    if (!confirmed) return;
    return runFor(
      webhook,
      async () => {
        await deleteWebhook(webhook.id);
        toastSuccess('Webhook deleted');
      },
      'Failed to delete the webhook',
    );
  };

  const failing = webhooks.filter((webhook) => webhook.problem || webhook.last_delivery?.status === 'failed').length;
  const summary =
    isLoading || isError ? undefined : (
      <>
        <span className={SUMMARY_BADGE}>
          {webhooks.length === 0 ? 'none' : `${webhooks.length} ${webhooks.length === 1 ? 'webhook' : 'webhooks'}`}
        </span>
        {failing > 0 && (
          <>
            {' '}
            <span className={`${SUMMARY_BADGE} border-red-500/45 text-red-300`}>
              <span className={`${STATUS_DOT} bg-red-500`}></span>
              {failing} failing
            </span>
          </>
        )}
      </>
    );

  return (
    <>
      <CollapsibleSection
        title="Webhooks"
        icon="fas fa-plug"
        summary={summary}
        actions={
          <button
            type="button"
            onClick={() => setEditing('new')}
            className={`${BTN_GHOST} flex shrink-0 items-center gap-2 px-3 py-1.5 text-xs`}
          >
            <i className="fas fa-plus"></i>
            Add webhook
          </button>
        }
      >
        {isLoading ? (
          <p className="text-xs text-white/70">Loading...</p>
        ) : isError ? (
          <p className="text-xs text-red-300">Failed to load webhooks</p>
        ) : webhooks.length === 0 ? (
          <p className="text-xs text-white/60">
            No webhooks. Send release, crash report and TUF failure events to Discord, Slack or your own endpoint.
          </p>
        ) : (
          <ul className="grid grid-cols-1 gap-2 lg:grid-cols-2">
            {webhooks.map((webhook) => {
              const isPending = pendingId === webhook.id;
              const last = webhook.last_delivery;
              const lastStyle = last ? DELIVERY_STATUS_STYLE[last.status] : undefined;
              return (
                <li key={webhook.id} className={ROW}>
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <p className={ROW_TITLE}>{webhook.name}</p>
                      <span className={`${STATUS_BADGE} border-white/25 py-0.5 text-xs text-white/80`}>
                        {webhookFormatLabel(webhook.format)}
                      </span>
                      {!webhook.enabled && (
                        <span className={`${STATUS_BADGE} border-amber-500/45 py-0.5 text-xs text-amber-300`}>Disabled</span>
                      )}
                    </div>
                    <div className={ROW_META}>
                      {webhook.format === 'slack_bot' ? (
                        <span className="truncate" title={webhook.channel}>
                          {webhook.channel}
                        </span>
                      ) : (
                        <span className="truncate" title={webhook.url}>
                          {webhook.url}
                        </span>
                      )}
                    </div>
                    <div className={ROW_META}>
                      <span>
                        {webhook.events.length} {webhook.events.length === 1 ? 'event' : 'events'}
                      </span>
                      <span aria-hidden="true">·</span>
                      {last && lastStyle ? (
                        <span className="inline-flex items-center gap-1.5" title={formatDate(last.at)}>
                          <span className={`${STATUS_DOT} ${lastStyle.dot}`}></span>
                          {lastStyle.label}
                          {last.status_code ? ` (HTTP ${last.status_code})` : ''}
                        </span>
                      ) : (
                        <span>No deliveries yet</span>
                      )}
                    </div>
                    {webhook.problem && (
                      <p className="mt-1 text-xs text-amber-300">
                        {webhook.problem}
                      </p>
                    )}
                  </div>
                  <span className={ACTION_GROUP}>
                    <button
                      type="button"
                      onClick={() => handleTest(webhook)}
                      disabled={pendingId !== null}
                      className={ICON_BUTTON}
                      title="Send test"
                      aria-label="Send test"
                    >
                      <i className={`fas ${isPending ? 'fa-spinner animate-spin' : 'fa-paper-plane'}`}></i>
                    </button>
                    <button
                      type="button"
                      onClick={() => setLogOf(webhook)}
                      className={ICON_BUTTON}
                      title="Delivery log"
                      aria-label="Delivery log"
                    >
                      <i className="fas fa-history"></i>
                    </button>
                    <button
                      type="button"
                      onClick={() => setEditing(webhook)}
                      className={ICON_BUTTON}
                      title="Edit webhook"
                      aria-label="Edit webhook"
                    >
                      <i className="fas fa-pen"></i>
                    </button>
                    {webhook.format === 'generic' && (
                      <button
                        type="button"
                        onClick={() => handleRotate(webhook)}
                        disabled={pendingId !== null}
                        className={ICON_BUTTON}
                        title="Rotate secret"
                        aria-label="Rotate secret"
                      >
                        <i className="fas fa-key"></i>
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() => handleDelete(webhook)}
                      disabled={pendingId !== null}
                      className={`${ACTION_BUTTON} text-red-300 hover:bg-red-500/20 disabled:cursor-not-allowed disabled:opacity-50`}
                      title="Delete webhook"
                      aria-label="Delete webhook"
                    >
                      <i className="fas fa-trash"></i>
                    </button>
                  </span>
                </li>
              );
            })}
          </ul>
        )}
      </CollapsibleSection>

      {editing && (
        <WebhookModal
          webhook={editing === 'new' ? undefined : editing}
          onClose={() => setEditing(null)}
          onCreate={handleCreate}
          onUpdate={handleUpdate}
        />
      )}

      {revealed && (
        <WebhookSecretModal
          secret={revealed.secret}
          webhookName={revealed.name}
          rotated={revealed.rotated}
          onClose={() => setRevealed(null)}
        />
      )}

      {logOf && <WebhookDeliveriesModal webhook={logOf} formatDate={formatDate} onClose={() => setLogOf(null)} />}
    </>
  );
};
