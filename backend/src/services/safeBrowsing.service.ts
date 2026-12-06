import { z } from 'zod';
import { env } from '../config/env.js';
import type { SafeBrowsingResult } from '../types/analysis.types.js';

const SAFE_BROWSING_V5_URL = 'https://safebrowsing.googleapis.com/v5/urls:search';

const safeBrowsingResponseSchema = z.object({
  threats: z
    .array(
      z.object({
        url: z.string().optional(),
        threatTypes: z.array(z.string()).default([]),
      })
    )
    .optional()
    .default([]),
  cacheDuration: z.string().optional(),
});

interface CacheEntry {
  result: SafeBrowsingResult;
  expiresAt: number;
}

interface SafeBrowsingDeps {
  apiKey?: string;
  timeoutMs?: number;
  fetchFn?: typeof fetch;
}

function parseCacheDurationMs(duration?: string): number {
  if (!duration) return 60_000;
  const match = duration.match(/^(\d+(?:\.\d+)?)s$/);
  if (!match) return 60_000;
  const seconds = Math.min(3600, Math.max(15, Number(match[1])));
  return seconds * 1000;
}

export function createSafeBrowsingService(deps: SafeBrowsingDeps = {}) {
  const apiKey = (deps.apiKey ?? env.SAFE_BROWSING_API_KEY).trim();
  const timeoutMs = deps.timeoutMs ?? env.EXTERNAL_API_TIMEOUT_MS;
  const fetchImpl = deps.fetchFn ?? fetch;
  const cache = new Map<string, CacheEntry>();

  async function checkUrl(params: {
    normalizedUrl: string;
    isPublicRoutable: boolean;
  }): Promise<SafeBrowsingResult> {
    if (!params.isPublicRoutable) {
      return {
        status: 'skipped',
        threats: [],
        message: 'Safe Browsing lookup skipped for non-public / private host.',
      };
    }

    if (!apiKey) {
      return {
        status: 'unavailable',
        threats: [],
        message: 'SAFE_BROWSING_API_KEY is not configured on the backend server.',
      };
    }

    const now = Date.now();
    const cached = cache.get(params.normalizedUrl);
    if (cached && cached.expiresAt > now) {
      return cached.result;
    }

    const endpoint = `${SAFE_BROWSING_V5_URL}?urls=${encodeURIComponent(params.normalizedUrl)}&key=${encodeURIComponent(apiKey)}`;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);

    try {
      const response = await fetchImpl(endpoint, {
        method: 'GET',
        headers: {
          Accept: 'application/json',
        },
        signal: controller.signal,
      });

      if (response.status === 429) {
        return {
          status: 'rate_limited',
          threats: [],
          message: 'Google Safe Browsing v5 rate limit exceeded.',
        };
      }

      if (!response.ok) {
        return {
          status: 'unavailable',
          threats: [],
          message: `Google Safe Browsing v5 lookup failed with HTTP ${response.status}.`,
        };
      }

      const json = (await response.json()) as unknown;
      const parsed = safeBrowsingResponseSchema.safeParse(json);
      if (!parsed.success) {
        return {
          status: 'unavailable',
          threats: [],
          message: 'Google Safe Browsing v5 returned an unexpected payload.',
        };
      }

      const uniqueThreats = Array.from(
        new Set(parsed.data.threats.flatMap((t) => t.threatTypes))
      );

      const result: SafeBrowsingResult =
        uniqueThreats.length > 0
          ? {
              status: 'matched',
              threats: uniqueThreats,
              cacheDuration: parsed.data.cacheDuration,
              message: `Safe Browsing v5 flagged threat categories: ${uniqueThreats.join(', ')}.`,
            }
          : {
              status: 'no_match',
              threats: [],
              cacheDuration: parsed.data.cacheDuration,
              message: 'No matches found in Google Safe Browsing v5 threat lists.',
            };

      cache.set(params.normalizedUrl, {
        result,
        expiresAt: now + parseCacheDurationMs(parsed.data.cacheDuration),
      });

      return result;
    } catch (error) {
      const isTimeout = error instanceof Error && error.name === 'AbortError';
      return {
        status: 'unavailable',
        threats: [],
        message: isTimeout
          ? 'Google Safe Browsing v5 request timed out.'
          : 'Unable to reach Google Safe Browsing v5 API.',
      };
    } finally {
      clearTimeout(timer);
    }
  }

  return { checkUrl };
}

const defaultSafeBrowsingService = createSafeBrowsingService();

export const checkUrlWithSafeBrowsing = defaultSafeBrowsingService.checkUrl;
