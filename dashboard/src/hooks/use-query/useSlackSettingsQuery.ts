import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import axiosInstance, { ApiError } from '@/config/axios';

// The token is write-only: the server never sends it back.
export interface SlackSettings {
  configured: boolean;
  team_id?: string;
  team_name?: string;
  bot_user_id?: string;
  bot_user_name?: string;
  default_channel?: string;
  updated_at?: string;
  updated_by?: string;
  // Why the saved token cannot be read; deliveries fail until it is saved again.
  problem?: string;
}

export interface SlackSettingsUpdate {
  token?: string;
  default_channel?: string;
}

const queryKey = ['slackSettings'];

const isForbidden = (error: unknown) => (error as ApiError | null)?.response?.status === 403;

export const useSlackSettingsQuery = (enabled = true) => {
  const queryClient = useQueryClient();

  const { data, isLoading, isError, error } = useQuery<SlackSettings>({
    queryKey,
    queryFn: async () => {
      const response = await axiosInstance.get('/settings/slack');
      return response.data as SlackSettings;
    },
    enabled,
    // Not retried: a team user's 403 is final, and an outage shows at once instead of after backoff.
    retry: false,
  });

  const saveMutation = useMutation({
    mutationFn: async (update: SlackSettingsUpdate) => {
      const response = await axiosInstance.put('/settings/slack', update);
      return response.data as SlackSettings;
    },
    onSuccess: (settings) => queryClient.setQueryData(queryKey, settings),
  });

  const removeMutation = useMutation({
    mutationFn: async () => {
      await axiosInstance.delete('/settings/slack');
    },
    onSuccess: () => queryClient.setQueryData<SlackSettings>(queryKey, { configured: false }),
  });

  return {
    settings: data,
    isLoading,
    isError,
    isForbidden: isForbidden(error),
    saveSettings: saveMutation.mutateAsync,
    removeSettings: removeMutation.mutateAsync,
  };
};
