import { z } from 'zod';
import { env } from '../config/env.js';
import type { ReputationSourceResult } from '../types/analysis.types.js';
import { setBoundedCache } from '../utils/boundedCache.js';

const URLHAUS_API_URL = 'https://urlhaus-api.abuse.ch/v1/url/';
const CACHE_TTL_MS = 10 * 60 * 1000;

const urlHausResponseSchema = z.object({
  query_status: z.string(),
  url_status: z.string().optional(),
  threat: z.string().optional(),
  tags: z.array(z.string()).nullable().optional(),
});

interface CacheEntry {
  result: ReputationSourceResult;
  expiresAt: number;
}

interface UrlHausDeps {
  apiKey?: string;
  timeoutMs?: number;
  fetchFn?: typeof fetch;
}

export function createUrlHausService(deps: UrlHausDeps = {}) {
  const apiKey = (deps.apiKey ?? env.URLHAUS_API_KEY).trim();
  const timeoutMs = deps.timeoutMs ?? env.EXTERNAL_API_TIMEOUT_MS;
  const fetchImpl = deps.fetchFn ?? fetch;
  const cache = new Map<string, CacheEntry>();

  async function checkUrl(params: {
    normalizedUrl: string;
    isPublicRoutable: boolean;
  }): Promise<ReputationSourceResult> {
    if (!params.isPublicRoutable) {
      return {
        status: 'skipped',
        threats: [],
        message: 'URLhaus lookup skipped for non-public / private host.',
      };
    }

    if (!apiKey) {
      return {
        status: 'not_configured',
        threats: [],
        message: 'URLHAUS_API_KEY is optional and not configured.',
      };
    }

    const now = Date.now();
    const cached = cache.get(params.normalizedUrl);
    if (cached && cached.expiresAt > now) {
      return cached.result;
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);

    try {
      const response = await fetchImpl(URLHAUS_API_URL, {
        method: 'POST',
        redirect: 'error',
        headers: {
          'Auth-Key': apiKey,
          'Content-Type': 'application/x-www-form-urlencoded',
          Accept: 'application/json',
        },
        body: new URLSearchParams({ url: params.normalizedUrl }).toString(),
        signal: controller.signal,
      });

      if (response.status === 429) {
        return {
          status: 'rate_limited',
          threats: [],
          message: 'URLhaus API rate limit exceeded.',
        };
      }

      if (!response.ok) {
        return {
          status: 'unavailable',
          threats: [],
          message: `URLhaus lookup failed with HTTP ${response.status}.`,
        };
      }

      const json = (await response.json()) as unknown;
      const parsed = urlHausResponseSchema.safeParse(json);
      if (!parsed.success) {
        return {
          status: 'unavailable',
          threats: [],
          message: 'URLhaus returned an unexpected payload.',
        };
      }

      const data = parsed.data;
      let result: ReputationSourceResult;

      if (data.query_status === 'ok') {
        const threats = [
          data.threat || 'malware_distribution',
          ...(data.tags ?? []),
        ].filter(Boolean);
        result = {
          status: 'matched',
          threats: Array.from(new Set(threats)),
          message: `URLhaus matched active/recorded threat (${threats.join(', ')}; status: ${data.url_status ?? 'unknown'}).`,
        };
      } else if (data.query_status === 'no_results') {
        result = {
          status: 'no_match',
          threats: [],
          message: 'No URLhaus threat record found for this URL.',
        };
      } else {
        result = {
          status: 'unavailable',
          threats: [],
          message: `URLhaus query returned status "${data.query_status}".`,
        };
      }

      setBoundedCache(cache, params.normalizedUrl, { result, expiresAt: now + CACHE_TTL_MS });
      return result;
    } catch (error) {
      const isTimeout = error instanceof Error && error.name === 'AbortError';
      return {
        status: 'unavailable',
        threats: [],
        message: isTimeout ? 'URLhaus lookup timed out.' : 'Unable to reach URLhaus API.',
      };
    } finally {
      clearTimeout(timer);
    }
  }

  return { checkUrl };
}

const defaultUrlHausService = createUrlHausService();

export const checkUrlWithUrlHaus = defaultUrlHausService.checkUrl;
