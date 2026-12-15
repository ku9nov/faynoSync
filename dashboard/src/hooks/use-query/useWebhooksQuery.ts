import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import axiosInstance, { ApiError } from '@/config/axios';

export const WEBHOOK_FORMATS = [
  { id: 'generic', label: 'Generic', placeholder: 'https://example.com/hooks/faynosync' },
  { id: 'discord', label: 'Discord', placeholder: 'https://discord.com/api/webhooks/...' },
  { id: 'slack', label: 'Slack', placeholder: 'https://hooks.slack.com/services/...' },
] as const;

// slack_bot is the Slack choice in bot mode: it posts with the token from Settings.
export type WebhookFormat = (typeof WEBHOOK_FORMATS)[number]['id'] | 'slack_bot';

export const webhookFormatLabel = (format: string) =>
  format === 'slack_bot' ? 'Slack bot' : (WEBHOOK_FORMATS.find((f) => f.id === format)?.label ?? format);

export const WEBHOOK_EVENTS = [
  { id: 'version.uploaded', label: 'Version uploaded', description: 'A version was uploaded or got new artifacts' },
  { id: 'version.published', label: 'Version published', description: 'Uploaded as published, or published later' },
  { id: 'version.unpublished', label: 'Version unpublished', description: 'A published version was unpublished' },
  { id: 'version.deleted', label: 'Version deleted', description: 'A version was deleted' },
  { id: 'report_group.created', label: 'New report group', description: 'A crash or error report started a new group' },
  { id: 'report_group.reopened', label: 'Report group reopened', description: 'A new report arrived for a resolved group' },
  { id: 'tuf.publish.failed', label: 'TUF publish failed', description: 'Adding or removing TUF artifacts failed' },
  { id: 'tuf.bump.failed', label: 'TUF re-sign failed', description: 'Expiring online metadata could not be re-signed' },
] as const;

export type WebhookEvent = (typeof WEBHOOK_EVENTS)[number]['id'];

// A Slack incoming webhook cannot edit its messages, so a message per upload would be noise.
export const eventsFor = (format: WebhookFormat) =>
  WEBHOOK_EVENTS.filter((event) => format !== 'slack' || event.id !== 'version.uploaded');

export type WebhookDeliveryStatus = 'pending' | 'delivering' | 'succeeded' | 'failed';

export interface WebhookLastDelivery {
  status: WebhookDeliveryStatus | 'retrying';
  at: string;
  status_code?: number;
}

export interface Webhook {
  id: string;
  app_id: string;
  name: string;
  url: string;
  channel?: string;
  format: WebhookFormat;
  events: string[];
  enabled: boolean;
  secret_prefix?: string;
  created_by: string;
  created_at: string;
  updated_at: string;
  last_delivery?: WebhookLastDelivery;
  // Why the stored URL or signing secret cannot be read; deliveries fail until it is fixed.
  problem?: string;
}

export interface WebhookAttempt {
  at: string;
  status_code?: number;
  error?: string;
  duration_ms: number;
  response_snippet?: string;
}

export interface WebhookDelivery {
  id: string;
  webhook_id: string;
  event: string;
  status: WebhookDeliveryStatus;
  attempts: number;
  next_attempt_at?: string;
  attempt_log: WebhookAttempt[];
  created_at: string;
  finished_at?: string;
  payload: unknown;
}

export interface WebhookDeliveriesPage {
  items: WebhookDelivery[];
  total: number;
  page: number;
  limit: number;
}

export interface WebhookInput {
  name: string;
  url?: string;
  channel?: string;
  format: WebhookFormat;
  events: string[];
  enabled: boolean;
}

export type WebhookUpdate = Partial<Omit<WebhookInput, 'format'>>;

export interface WebhookWithSecret {
  webhook: Webhook;
  secret?: string;
}

export const WEBHOOK_DELIVERIES_LIMIT = 20;

const isForbidden = (error: unknown) => (error as ApiError | null)?.response?.status === 403;

export const useWebhooksQuery = (appId: string) => {
  const queryClient = useQueryClient();
  const queryKey = ['webhooks', appId];

  const { data: webhooks = [], isLoading, isError, error } = useQuery<Webhook[]>({
    queryKey,
    queryFn: async () => {
      const response = await axiosInstance.get('/webhooks', { params: { app_id: appId } });
      return response.data.webhooks || [];
    },
    enabled: !!appId,
    // 403 means the user may not edit this app; retrying will not change that.
    retry: (failureCount, err) => !isForbidden(err) && failureCount < 3,
  });

  const invalidate = () => queryClient.invalidateQueries({ queryKey });

  const createMutation = useMutation({
    mutationFn: async (input: WebhookInput) => {
      const response = await axiosInstance.post('/webhooks', { app_id: appId, ...input });
      return response.data as WebhookWithSecret;
    },
    onSuccess: invalidate,
  });

  const updateMutation = useMutation({
    mutationFn: async ({ id, update }: { id: string; update: WebhookUpdate }) => {
      const response = await axiosInstance.patch(`/webhooks/${id}`, update);
      return response.data.webhook as Webhook;
    },
    onSuccess: invalidate,
  });

  const deleteMutation = useMutation({
    mutationFn: async (id: string) => {
      await axiosInstance.delete(`/webhooks/${id}`);
    },
    onSuccess: invalidate,
  });

  const rotateMutation = useMutation({
    mutationFn: async (id: string) => {
      const response = await axiosInstance.post(`/webhooks/${id}/secret`);
      return response.data as WebhookWithSecret;
    },
    onSuccess: invalidate,
  });

  const testMutation = useMutation({
    mutationFn: async (id: string) => {
      const response = await axiosInstance.post(`/webhooks/${id}/test`);
      return response.data.delivery as WebhookDelivery;
    },
    onSettled: (_data, _error, id) => {
      invalidate();
      queryClient.invalidateQueries({ queryKey: ['webhookDeliveries', id] });
    },
  });

  return {
    webhooks,
    isLoading,
    isError,
    isForbidden: isForbidden(error),
    createWebhook: createMutation.mutateAsync,
    updateWebhook: (id: string, update: WebhookUpdate) => updateMutation.mutateAsync({ id, update }),
    deleteWebhook: deleteMutation.mutateAsync,
    rotateSecret: rotateMutation.mutateAsync,
    sendTest: testMutation.mutateAsync,
  };
};

export const useWebhookDeliveriesQuery = (webhookId: string, status: WebhookDeliveryStatus | '', page: number) =>
  useQuery<WebhookDeliveriesPage>({
    queryKey: ['webhookDeliveries', webhookId, status, page],
    queryFn: async () => {
      const response = await axiosInstance.get(`/webhooks/${webhookId}/deliveries`, {
        params: { page, limit: WEBHOOK_DELIVERIES_LIMIT, ...(status && { status }) },
      });
      return response.data as WebhookDeliveriesPage;
    },
  });
