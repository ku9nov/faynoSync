import { StepStatus, TaskState } from '@/components/settings/tuf/types';

export const getStatusColor = (status: StepStatus) => {
  switch (status) {
    case 'ready':
      return 'text-blue-300';
    case 'in-progress':
      return 'text-amber-300';
    case 'success':
      return 'text-green-300';
    case 'error':
      return 'text-red-300';
    case 'waiting':
    case 'disabled':
    default:
      return 'text-white/60';
  }
};

export const getStatusIcon = (status: StepStatus) => {
  switch (status) {
    case 'ready':
      return 'fa-circle';
    case 'in-progress':
      return 'fa-spinner fa-spin';
    case 'success':
      return 'fa-check-circle';
    case 'error':
      return 'fa-times-circle';
    case 'waiting':
      return 'fa-clock';
    case 'disabled':
    default:
      return 'fa-circle';
  }
};

export const getTaskStateColor = (state: TaskState) => {
  switch (state) {
    case 'SUCCESS':
      return 'text-green-300';
    case 'FAILURE':
      return 'text-red-300';
    case 'PENDING':
      return 'text-amber-300';
    default:
      return 'text-white/60';
  }
};
