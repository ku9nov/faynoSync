import React, { useEffect, useState } from 'react';
import { BaseModal } from '@/components/common/BaseModal';
import { apiErrorMessage } from '@/config/axios';
import {
  WEBHOOK_DELIVERIES_LIMIT,
  Webhook,
  WebhookDelivery,
  WebhookDeliveryStatus,
  useWebhookDeliveriesQuery,
} from '@/hooks/use-query/useWebhooksQuery';
import {
  BTN_GHOST,
  DELIVERY_STATUS_STYLE,
  ROW_META,
  SEGMENTED_GROUP,
  STATUS_BADGE,
  STATUS_DOT,
  segmentedButton,
} from '@/components/common/ui';

interface WebhookDeliveriesModalProps {
  webhook: Webhook;
  formatDate: (dateString: string) => string;
  onClose: () => void;
}

const FILTERS: { value: WebhookDeliveryStatus | ''; label: string }[] = [
  { value: '', label: 'All' },
  { value: 'pending', label: 'Pending' },
  { value: 'succeeded', label: 'Succeeded' },
  { value: 'failed', label: 'Failed' },
];

const attemptSummary = (delivery: WebhookDelivery) => {
  const last = delivery.attempt_log[delivery.attempt_log.length - 1];
  if (!last) return null;
  return last.error || (last.status_code ? `HTTP ${last.status_code}` : null);
};

const DeliveryRow: React.FC<{ delivery: WebhookDelivery; formatDate: (dateString: string) => string }> = ({
  delivery,
  formatDate,
}) => {
  const [open, setOpen] = useState(false);
  const style = DELIVERY_STATUS_STYLE[delivery.status] ?? DELIVERY_STATUS_STYLE.pending;
  const summary = attemptSummary(delivery);

  return (
    <li className="rounded-lg border border-white/15 bg-violet-950/30 px-3 py-2.5">
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-mono text-sm font-semibold text-theme-primary">{delivery.event}</span>
            <span className={`${STATUS_BADGE} ${style.badge} py-0.5 text-xs`}>
              <span className={`${STATUS_DOT} ${style.dot}`}></span>
              {style.label}
            </span>
          </div>
          <div className={`${ROW_META} mt-1`}>
            <span>{formatDate(delivery.created_at)}</span>
            <span aria-hidden="true">·</span>
            <span>
              {delivery.attempts} {delivery.attempts === 1 ? 'attempt' : 'attempts'}
            </span>
            {summary && (
              <>
                <span aria-hidden="true">·</span>
                <span className="break-all">{summary}</span>
              </>
            )}
            {delivery.status === 'pending' && delivery.next_attempt_at && (
              <>
                <span aria-hidden="true">·</span>
                <span>Next attempt {formatDate(delivery.next_attempt_at)}</span>
              </>
            )}
          </div>
        </div>
        <button
          type="button"
          onClick={() => setOpen((prev) => !prev)}
          aria-expanded={open}
          className={`${BTN_GHOST} shrink-0 px-3 py-1 text-xs`}
        >
          {open ? 'Hide' : 'Details'}
        </button>
      </div>

      {open && (
        <div className="mt-3 space-y-3">
          {delivery.attempt_log.length > 0 && (
            <ol className="space-y-1 text-xs text-white/70">
              {delivery.attempt_log.map((attempt, index) => (
                <li key={`${attempt.at}-${index}`} className="font-mono">
                  #{index + 1} {formatDate(attempt.at)} · {attempt.status_code ? `HTTP ${attempt.status_code}` : 'no response'} ·{' '}
                  {attempt.duration_ms} ms
                  {attempt.error && <span className="block break-all text-red-300">{attempt.error}</span>}
                  {attempt.response_snippet && (
                    <span className="block break-all text-white/50">{attempt.response_snippet}</span>
                  )}
                </li>
              ))}
            </ol>
          )}
          <pre className="max-h-72 overflow-auto rounded-md border border-white/10 bg-black/30 p-3 font-mono text-xs text-white/85">
            {JSON.stringify(delivery.payload, null, 2)}
          </pre>
        </div>
      )}
    </li>
  );
};

export const WebhookDeliveriesModal: React.FC<WebhookDeliveriesModalProps> = ({ webhook, formatDate, onClose }) => {
  const [status, setStatus] = useState<WebhookDeliveryStatus | ''>('');
  const [page, setPage] = useState(1);
  const { data, isLoading, isError, error, refetch, isFetching } = useWebhookDeliveriesQuery(webhook.id, status, page);

  const total = data?.total ?? 0;
  const totalPages = Math.max(1, Math.ceil(total / WEBHOOK_DELIVERIES_LIMIT));
  const items = data?.items ?? [];

  // Deliveries expire and change status, so a refresh can find fewer pages than before.
  useEffect(() => {
    if (data && page > totalPages) setPage(totalPages);
  }, [data, page, totalPages]);

  const changeFilter = (value: WebhookDeliveryStatus | '') => {
    setStatus(value);
    setPage(1);
  };

  return (
    <BaseModal title="Delivery log" onClose={onClose} className="w-[760px] max-w-[95vw] max-h-[90vh] overflow-y-auto">
      <p className="mb-4 text-sm text-white/70">
        Webhook: <span className="font-semibold text-theme-primary">{webhook.name}</span>. Deliveries are kept for 30
        days after they finish.
      </p>

      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <span className={SEGMENTED_GROUP} role="group" aria-label="Status">
          {FILTERS.map((filter, index) => (
            <button
              key={filter.label}
              type="button"
              aria-pressed={status === filter.value}
              onClick={() => changeFilter(filter.value)}
              className={segmentedButton(status === filter.value, index > 0)}
            >
              {filter.label}
            </button>
          ))}
        </span>
        <button
          type="button"
          onClick={() => refetch()}
          disabled={isFetching}
          className={`${BTN_GHOST} flex items-center gap-2 px-3 py-1 text-xs`}
        >
          <i className={`fas fa-sync-alt ${isFetching ? 'animate-spin' : ''}`}></i>
          Refresh
        </button>
      </div>

      {isLoading ? (
        <p className="text-sm text-white/70">Loading...</p>
      ) : isError ? (
        <p className="text-sm text-red-300">{apiErrorMessage(error, 'Failed to load deliveries')}</p>
      ) : items.length === 0 ? (
        <p className="text-sm text-white/70">No deliveries yet.</p>
      ) : (
        <ul className="space-y-2">
          {items.map((delivery) => (
            <DeliveryRow key={delivery.id} delivery={delivery} formatDate={formatDate} />
          ))}
        </ul>
      )}

      {totalPages > 1 && (
        <div className="mt-4 flex items-center justify-end gap-3 text-sm text-white/70">
          <button
            type="button"
            onClick={() => setPage((prev) => prev - 1)}
            disabled={page <= 1}
            className={`${BTN_GHOST} px-3 py-1 text-xs`}
          >
            Previous
          </button>
          <span>
            Page {page} of {totalPages}
          </span>
          <button
            type="button"
            onClick={() => setPage((prev) => prev + 1)}
            disabled={page >= totalPages}
            className={`${BTN_GHOST} px-3 py-1 text-xs`}
          >
            Next
          </button>
        </div>
      )}
    </BaseModal>
  );
};
