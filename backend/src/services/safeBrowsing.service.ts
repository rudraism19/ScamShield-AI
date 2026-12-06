import { z } from 'zod';
import { env } from '../config/env.js';
import type { SafeBrowsingResult } from '../types/analysis.types.js';
import { setBoundedCache } from '../utils/boundedCache.js';

const SAFE_BROWSING_V5_URL = 'https://safebrowsing.googleapis.com/v5/urls:search';

const SAFE_BROWSING_THREAT_ENUM: Record<number, string> = {
  0: 'THREAT_TYPE_UNSPECIFIED',
  1: 'MALWARE',
  2: 'SOCIAL_ENGINEERING',
  3: 'UNWANTED_SOFTWARE',
  4: 'POTENTIALLY_HARMFUL_APPLICATION',
};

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

function readVarint(buf: Buffer, offset: number): { value: number; nextOffset: number } {
  let result = 0;
  let shift = 0;
  let pos = offset;

  while (pos < buf.length) {
    const byte = buf[pos++];
    result |= (byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) {
      return { value: result >>> 0, nextOffset: pos };
    }
    shift += 7;
    if (shift > 35) {
      throw new Error('Protobuf varint overflow');
    }
  }

  throw new Error('Unexpected end of protobuf varint');
}

function skipField(buf: Buffer, wireType: number, offset: number): number {
  switch (wireType) {
    case 0:
      return readVarint(buf, offset).nextOffset;
    case 1:
      return offset + 8;
    case 2: {
      const { value: len, nextOffset } = readVarint(buf, offset);
      return nextOffset + len;
    }
    case 5:
      return offset + 4;
    default:
      throw new Error(`Unsupported protobuf wire type: ${wireType}`);
  }
}

function decodeDurationSeconds(buf: Buffer): string | undefined {
  let pos = 0;
  while (pos < buf.length) {
    const tag = readVarint(buf, pos);
    pos = tag.nextOffset;
    const fieldNumber = tag.value >>> 3;
    const wireType = tag.value & 0x07;

    if (fieldNumber === 1 && wireType === 0) {
      const seconds = readVarint(buf, pos);
      return `${seconds.value}s`;
    }
    pos = skipField(buf, wireType, pos);
  }
  return undefined;
}

function decodeThreatMessage(buf: Buffer): { url?: string; threatTypes: string[] } {
  let pos = 0;
  let url: string | undefined;
  const threatTypes: string[] = [];

  while (pos < buf.length) {
    const tag = readVarint(buf, pos);
    pos = tag.nextOffset;
    const fieldNumber = tag.value >>> 3;
    const wireType = tag.value & 0x07;

    if (fieldNumber === 1 && wireType === 2) {
      const len = readVarint(buf, pos);
      const end = len.nextOffset + len.value;
      url = buf.subarray(len.nextOffset, end).toString('utf-8');
      pos = end;
    } else if (fieldNumber === 2 && wireType === 2) {
      const len = readVarint(buf, pos);
      const end = len.nextOffset + len.value;
      let inner = len.nextOffset;
      while (inner < end) {
        const enumVal = readVarint(buf, inner);
        threatTypes.push(
          SAFE_BROWSING_THREAT_ENUM[enumVal.value] ?? `THREAT_TYPE_${enumVal.value}`
        );
        inner = enumVal.nextOffset;
      }
      pos = end;
    } else if (fieldNumber === 2 && wireType === 0) {
      const enumVal = readVarint(buf, pos);
      threatTypes.push(
        SAFE_BROWSING_THREAT_ENUM[enumVal.value] ?? `THREAT_TYPE_${enumVal.value}`
      );
      pos = enumVal.nextOffset;
    } else {
      pos = skipField(buf, wireType, pos);
    }
  }

  return { url, threatTypes };
}

export function decodeSafeBrowsingV5Protobuf(buf: Buffer): {
  threats: Array<{ url?: string; threatTypes: string[] }>;
  cacheDuration?: string;
} {
  const threats: Array<{ url?: string; threatTypes: string[] }> = [];
  let cacheDuration: string | undefined;
  let pos = 0;

  while (pos < buf.length) {
    const tag = readVarint(buf, pos);
    pos = tag.nextOffset;
    const fieldNumber = tag.value >>> 3;
    const wireType = tag.value & 0x07;

    if (fieldNumber === 1 && wireType === 2) {
      const len = readVarint(buf, pos);
      const end = len.nextOffset + len.value;
      threats.push(decodeThreatMessage(buf.subarray(len.nextOffset, end)));
      pos = end;
    } else if (fieldNumber === 2 && wireType === 2) {
      const len = readVarint(buf, pos);
      const end = len.nextOffset + len.value;
      cacheDuration = decodeDurationSeconds(buf.subarray(len.nextOffset, end));
      pos = end;
    } else {
      pos = skipField(buf, wireType, pos);
    }
  }

  return { threats, cacheDuration };
}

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
        redirect: 'error',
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

      const contentType = (response.headers.get('content-type') ?? '').toLowerCase();
      let parsedData: { threats: Array<{ url?: string; threatTypes: string[] }>; cacheDuration?: string };

      if (contentType.includes('application/json')) {
        const json = (await response.json()) as unknown;
        const parsed = safeBrowsingResponseSchema.safeParse(json);
        if (!parsed.success) {
          return {
            status: 'unavailable',
            threats: [],
            message: 'Google Safe Browsing v5 returned an unexpected JSON payload.',
          };
        }
        parsedData = parsed.data;
      } else {
        const rawBuf = Buffer.from(await response.arrayBuffer());
        parsedData = decodeSafeBrowsingV5Protobuf(rawBuf);
      }

      const uniqueThreats = Array.from(
        new Set(parsedData.threats.flatMap((t) => t.threatTypes))
      );

      const result: SafeBrowsingResult =
        uniqueThreats.length > 0
          ? {
              status: 'matched',
              threats: uniqueThreats,
              cacheDuration: parsedData.cacheDuration,
              message: `Safe Browsing v5 flagged threat categories: ${uniqueThreats.join(', ')}.`,
            }
          : {
              status: 'no_match',
              threats: [],
              cacheDuration: parsedData.cacheDuration,
              message: 'No matches found in Google Safe Browsing v5 threat lists.',
            };

      setBoundedCache(cache, params.normalizedUrl, {
        result,
        expiresAt: now + parseCacheDurationMs(parsedData.cacheDuration),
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
