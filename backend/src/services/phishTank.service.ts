import { z } from 'zod';
import { env } from '../config/env.js';
import type { ReputationSourceResult } from '../types/analysis.types.js';
import { setBoundedCache } from '../utils/boundedCache.js';

const PHISHTANK_API_URL = 'https://checkurl.phishtank.com/checkurl/';
const CACHE_TTL_MS = 15 * 60 * 1000;

const phishTankResponseSchema = z.object({
  results: z
    .object({
      in_database: z.boolean().optional(),
      valid: z.boolean().optional(),
      verified: z.boolean().optional(),
      phish_detail_page: z.string().optional(),
    })
    .optional(),
});

interface CacheEntry {
  result: ReputationSourceResult;
  expiresAt: number;
}

interface PhishTankDeps {
  apiKey?: string;
  timeoutMs?: number;
  fetchFn?: typeof fetch;
}

export function createPhishTankService(deps: PhishTankDeps = {}) {
  const apiKey = (deps.apiKey ?? env.PHISHTANK_API_KEY).trim();
  const timeoutMs = deps.timeoutMs ?? Math.min(env.EXTERNAL_API_TIMEOUT_MS, 5000);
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
        message: 'PhishTank lookup skipped for non-public / private host.',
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
      const formParams = new URLSearchParams({
        url: params.normalizedUrl,
        format: 'json',
      });
      if (apiKey) {
        formParams.set('app_key', apiKey);
      }

      const response = await fetchImpl(PHISHTANK_API_URL, {
        method: 'POST',
        redirect: 'error',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          'User-Agent': 'phishtank/scamshield-ai',
          Accept: 'application/json',
        },
        body: formParams.toString(),
        signal: controller.signal,
      });

      if (response.status === 429 || response.status === 509) {
        return {
          status: 'rate_limited',
          threats: [],
          message: 'PhishTank API rate limit exceeded.',
        };
      }

      if (!response.ok) {
        return {
          status: 'unavailable',
          threats: [],
          message: `PhishTank lookup failed with HTTP ${response.status}.`,
        };
      }

      const json = (await response.json()) as unknown;
      const parsed = phishTankResponseSchema.safeParse(json);
      if (!parsed.success || !parsed.data.results) {
        return {
          status: 'unavailable',
          threats: [],
          message: 'PhishTank returned an unexpected response.',
        };
      }

      const { in_database, valid, verified } = parsed.data.results;
      let result: ReputationSourceResult;

      if (in_database && valid) {
        result = {
          status: 'matched',
          threats: ['PHISHING'],
          message: verified
            ? 'PhishTank confirmed this URL as a verified active phishing page.'
            : 'PhishTank listed this URL as a reported valid phishing submission.',
        };
      } else {
        result = {
          status: 'no_match',
          threats: [],
          message: 'URL is not currently listed in PhishTank database.',
        };
      }

      setBoundedCache(cache, params.normalizedUrl, { result, expiresAt: now + CACHE_TTL_MS });
      return result;
    } catch (error) {
      const isTimeout = error instanceof Error && error.name === 'AbortError';
      return {
        status: 'unavailable',
        threats: [],
        message: isTimeout ? 'PhishTank lookup timed out.' : 'Unable to reach PhishTank API.',
      };
    } finally {
      clearTimeout(timer);
    }
  }

  return { checkUrl };
}

const defaultPhishTankService = createPhishTankService();

export const checkUrlWithPhishTank = defaultPhishTankService.checkUrl;
