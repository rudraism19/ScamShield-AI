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
  const { timeoutMs = 25000, headers, body, ...rest } = options;
  const controller = new AbortController();
  const timeoutId = window.setTimeout(() => controller.abort(), timeoutMs);

  const url = `${API_BASE_URL}${path}`;
  const isFormData = typeof FormData !== 'undefined' && body instanceof FormData;

  try {
    const response = await fetch(url, {
      ...rest,
      body,
      signal: controller.signal,
      headers: isFormData
        ? headers
        : {
            'Content-Type': 'application/json',
            ...headers,
          },
    });

    const data = (await response.json().catch(() => null)) as
      | (T & {
          success?: boolean;
          error?: {
            code?: string;
            message?: string;
            details?: Array<{ field: string; message: string }>;
          };
        })
      | null;

    if (!response.ok) {
      const detailMessage = data?.error?.details?.[0]?.message;
      const errorMessage =
        detailMessage ||
        data?.error?.message ||
        `Request failed with status ${response.status}`;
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
      throw new ApiClientError('Analysis request timed out. Please try again.', 408, 'TIMEOUT');
    }
    throw new ApiClientError(
      'Unable to reach ScamShield AI backend API. Confirm the Express server is running.',
      0,
      'NETWORK_ERROR'
    );
  } finally {
    window.clearTimeout(timeoutId);
  }
}
