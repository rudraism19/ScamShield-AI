import { z } from 'zod';
import { env } from '../config/env.js';
import type { VirusTotalResult } from '../types/analysis.types.js';
import { setBoundedCache } from '../utils/boundedCache.js';

const VIRUSTOTAL_API_BASE = 'https://www.virustotal.com/api/v3';
const REPORT_CACHE_TTL_MS = 10 * 60 * 1000;
const SUBMISSION_COOLDOWN_MS = 15 * 60 * 1000;

const virusTotalReportSchema = z.object({
  data: z
    .object({
      id: z.string().optional(),
      attributes: z
        .object({
          last_analysis_date: z.number().optional(),
          last_analysis_stats: z
            .object({
              malicious: z.number().int().nonnegative().default(0),
              suspicious: z.number().int().nonnegative().default(0),
              harmless: z.number().int().nonnegative().default(0),
              undetected: z.number().int().nonnegative().default(0),
              timeout: z.number().int().nonnegative().default(0),
            })
            .optional(),
        })
        .optional(),
    })
    .optional(),
});

interface CachedReport {
  result: VirusTotalResult;
  expiresAt: number;
}

interface VirusTotalDeps {
  apiKey?: string;
  timeoutMs?: number;
  fetchFn?: typeof fetch;
}

export function encodeVirusTotalUrlId(normalizedUrl: string): string {
  return Buffer.from(normalizedUrl, 'utf-8').toString('base64url');
}

export function createVirusTotalService(deps: VirusTotalDeps = {}) {
  const apiKey = (deps.apiKey ?? env.VIRUSTOTAL_API_KEY).trim();
  const timeoutMs = deps.timeoutMs ?? env.EXTERNAL_API_TIMEOUT_MS;
  const fetchImpl = deps.fetchFn ?? fetch;

  const reportCache = new Map<string, CachedReport>();
  const recentSubmissions = new Map<string, number>();

  async function submitOnceIfAllowed(
    normalizedUrl: string,
    urlId: string
  ): Promise<VirusTotalResult> {
    const now = Date.now();
    const lastSubmittedAt = recentSubmissions.get(urlId);
    if (lastSubmittedAt && now - lastSubmittedAt < SUBMISSION_COOLDOWN_MS) {
      return {
        status: 'pending',
        urlId,
        message: 'VirusTotal analysis already queued recently; skipping duplicate submission.',
      };
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);

    try {
      const response = await fetchImpl(`${VIRUSTOTAL_API_BASE}/urls`, {
        method: 'POST',
        redirect: 'error',
        headers: {
          'x-apikey': apiKey,
          'Content-Type': 'application/x-www-form-urlencoded',
          Accept: 'application/json',
        },
        body: new URLSearchParams({ url: normalizedUrl }).toString(),
        signal: controller.signal,
      });

      if (response.status === 429) {
        return {
          status: 'rate_limited',
          urlId,
          message: 'VirusTotal API rate limit reached during submission.',
        };
      }

      if (!response.ok) {
        return {
          status: 'unavailable',
          urlId,
          message: `VirusTotal URL submission failed with HTTP ${response.status}.`,
        };
      }

      setBoundedCache(recentSubmissions, urlId, now);
      return {
        status: 'pending',
        urlId,
        message: 'URL submitted to VirusTotal for analysis; report is pending.',
      };
    } catch (error) {
      const isTimeout = error instanceof Error && error.name === 'AbortError';
      return {
        status: 'unavailable',
        urlId,
        message: isTimeout
          ? 'VirusTotal submission timed out.'
          : 'Unable to reach VirusTotal API.',
      };
    } finally {
      clearTimeout(timer);
    }
  }

  async function checkUrl(params: {
    normalizedUrl: string;
    isPublicRoutable: boolean;
    submitIfNotFound?: boolean;
  }): Promise<VirusTotalResult> {
    if (!params.isPublicRoutable) {
      return {
        status: 'skipped',
        message: 'VirusTotal lookup skipped for non-public / private host.',
      };
    }

    if (!apiKey) {
      return {
        status: 'not_configured',
        message: 'VIRUSTOTAL_API_KEY is optional and not configured.',
      };
    }

    const urlId = encodeVirusTotalUrlId(params.normalizedUrl);
    const now = Date.now();
    const cached = reportCache.get(urlId);
    if (cached && cached.expiresAt > now) {
      return cached.result;
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);

    try {
      const response = await fetchImpl(`${VIRUSTOTAL_API_BASE}/urls/${urlId}`, {
        method: 'GET',
        redirect: 'error',
        headers: {
          'x-apikey': apiKey,
          Accept: 'application/json',
        },
        signal: controller.signal,
      });

      if (response.status === 404) {
        if (params.submitIfNotFound === false) {
          return {
            status: 'not_found',
            urlId,
            message: 'No existing VirusTotal report found for this URL.',
          };
        }
        return submitOnceIfAllowed(params.normalizedUrl, urlId);
      }

      if (response.status === 429) {
        return {
          status: 'rate_limited',
          urlId,
          message: 'VirusTotal API rate limit reached.',
        };
      }

      if (!response.ok) {
        return {
          status: 'unavailable',
          urlId,
          message: `VirusTotal report lookup failed with HTTP ${response.status}.`,
        };
      }

      const json = (await response.json()) as unknown;
      const parsed = virusTotalReportSchema.safeParse(json);
      if (!parsed.success || !parsed.data.data?.attributes) {
        return {
          status: 'unavailable',
          urlId,
          message: 'VirusTotal returned an unexpected report structure.',
        };
      }

      const attrs = parsed.data.data.attributes;
      if (!attrs.last_analysis_stats) {
        return {
          status: 'pending',
          urlId,
          message: 'VirusTotal analysis is currently pending.',
        };
      }

      const result: VirusTotalResult = {
        status: 'completed',
        urlId,
        stats: attrs.last_analysis_stats,
        analysisDate: attrs.last_analysis_date
          ? new Date(attrs.last_analysis_date * 1000).toISOString()
          : undefined,
        message: `VirusTotal vendors: ${attrs.last_analysis_stats.malicious} malicious, ${attrs.last_analysis_stats.suspicious} suspicious, ${attrs.last_analysis_stats.harmless} harmless.`,
      };

      setBoundedCache(reportCache, urlId, {
        result,
        expiresAt: now + REPORT_CACHE_TTL_MS,
      });

      return result;
    } catch (error) {
      const isTimeout = error instanceof Error && error.name === 'AbortError';
      return {
        status: 'unavailable',
        urlId,
        message: isTimeout
          ? 'VirusTotal report request timed out.'
          : 'Unable to reach VirusTotal API.',
      };
    } finally {
      clearTimeout(timer);
    }
  }

  return { checkUrl };
}

const defaultVirusTotalService = createVirusTotalService();

export const checkUrlWithVirusTotal = defaultVirusTotalService.checkUrl;
