import { apiRequest } from '@/services/apiClient';

export interface ApiHealthPayload {
  success: boolean;
  message: string;
}

export interface ApiHealthState {
  status: 'online' | 'offline' | 'checking';
  message: string;
  checkedAt: string | null;
}

export async function fetchApiHealth(): Promise<ApiHealthPayload> {
  return apiRequest<ApiHealthPayload>('/api/health', {
    method: 'GET',
    timeoutMs: 4000,
  });
}
