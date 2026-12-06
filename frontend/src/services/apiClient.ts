const API_BASE_URL = (import.meta.env.VITE_API_BASE_URL as string | undefined)?.replace(/\/$/, '') ?? '';

export class ApiClientError extends Error {
  public readonly status: number;
  public readonly code: string;

  constructor(message: string, status = 500, code = 'API_ERROR') {
    super(message);
    this.name = 'ApiClientError';
    this.status = status;
    this.code = code;
  }
}

interface RequestOptions extends RequestInit {
  timeoutMs?: number;
}

export async function apiRequest<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const { timeoutMs = 6000, headers, ...rest } = options;
  const controller = new AbortController();
  const timeoutId = window.setTimeout(() => controller.abort(), timeoutMs);

  const url = `${API_BASE_URL}${path}`;

  try {
    const response = await fetch(url, {
      ...rest,
      signal: controller.signal,
      headers: {
        'Content-Type': 'application/json',
        ...headers,
      },
    });

    const data = (await response.json().catch(() => null)) as
      | (T & { success?: boolean; error?: { code?: string; message?: string } })
      | null;

    if (!response.ok) {
      const errorMessage =
        data?.error?.message ?? `Request failed with status ${response.status}`;
      const errorCode = data?.error?.code ?? 'HTTP_ERROR';
      throw new ApiClientError(errorMessage, response.status, errorCode);
    }

    if (!data) {
      throw new ApiClientError('Empty response received from API', response.status, 'EMPTY_RESPONSE');
    }

    return data;
  } catch (error) {
    if (error instanceof ApiClientError) {
      throw error;
    }
    if (error instanceof DOMException && error.name === 'AbortError') {
      throw new ApiClientError('API request timed out', 408, 'TIMEOUT');
    }
    throw new ApiClientError('Unable to reach ScamShield AI backend service', 0, 'NETWORK_ERROR');
  } finally {
    window.clearTimeout(timeoutId);
  }
}
