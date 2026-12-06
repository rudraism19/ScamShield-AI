import net from 'node:net';
import type { AnalysisIndicator, UrlInspectionDetails } from '../types/analysis.types.js';
import { AppError } from './AppError.js';

const SUSPICIOUS_TLDS = new Set([
  'top',
  'xyz',
  'tk',
  'ml',
  'ga',
  'cf',
  'gq',
  'click',
  'zip',
  'mov',
  'info',
  'buzz',
  'rest',
  'work',
  'cfd',
  'sbs',
]);

const URL_SHORTENERS = new Set([
  'bit.ly',
  'tinyurl.com',
  't.co',
  'is.gd',
  'cutt.ly',
  'rb.gy',
  'ow.ly',
  'buff.ly',
  'shorturl.at',
]);

const BRAND_LOOKALIKE_PATTERNS: Array<{ pattern: RegExp; note: string }> = [
  { pattern: /paypa[1l]|pay-?pal.*(verify|secure|login)/i, note: 'PayPal lookalike pattern' },
  { pattern: /micros[0o]ft.*(support|login|verify|oauth)/i, note: 'Microsoft lookalike pattern' },
  { pattern: /app[1l]e.*(id|support|verify|icloud)/i, note: 'Apple lookalike pattern' },
  { pattern: /arnazon|amaz[0o]n.*(verify|billing|prime)/i, note: 'Amazon lookalike pattern' },
  { pattern: /g[0o]{2}gle.*(verify|security|account)/i, note: 'Google lookalike pattern' },
  { pattern: /chase.*(verify|unlock|auth)|wellsfarg[0o]/i, note: 'Banking lookalike pattern' },
];

const SENSITIVE_PATH_KEYWORDS = [
  'login',
  'signin',
  'verify',
  'verification',
  'unlock',
  'suspend',
  'oauth',
  'password',
  'wallet',
  'airdrop',
  'claim',
  'billing',
  'invoice',
  'otp',
];

function isPrivateOrReservedIpv4(ip: string): boolean {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b] = parts;
  if (a === 10) return true; // 10.0.0.0/8
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local / cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
  if (a === 192 && b === 168) return true; // 192.168.0.0/16
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  return false;
}

function isPrivateOrReservedIpv6(ip: string): boolean {
  const normalized = ip.toLowerCase();
  return (
    normalized === '::1' ||
    normalized === '::' ||
    normalized.startsWith('0:0:0:0:0:0:0:1') ||
    normalized.startsWith('0:0:0:0:0:ffff:') ||
    normalized.startsWith('fe80:') ||
    normalized.startsWith('fc') ||
    normalized.startsWith('fd') ||
    normalized.startsWith('::ffff:127.') ||
    normalized.startsWith('::ffff:7f') ||
    normalized.startsWith('::ffff:10.') ||
    normalized.startsWith('::ffff:0a') ||
    normalized.startsWith('::ffff:192.168.') ||
    normalized.startsWith('::ffff:c0a8:') ||
    normalized.startsWith('::ffff:169.254.') ||
    normalized.startsWith('::ffff:a9fe:') ||
    normalized.startsWith('::ffff:ac1')
  );
}

export function isPrivateOrInternalHostname(hostname: string): boolean {
  const cleanHost = hostname.replace(/^\[|\]$/g, '').toLowerCase();

  if (
    cleanHost === 'localhost' ||
    cleanHost === 'metadata.google.internal' ||
    cleanHost === 'metadata.goog' ||
    cleanHost === 'instance-data' ||
    cleanHost.endsWith('.localhost') ||
    cleanHost.endsWith('.local') ||
    cleanHost.endsWith('.internal') ||
    cleanHost.endsWith('.arpa')
  ) {
    return true;
  }

  const ipVersion = net.isIP(cleanHost);
  if (ipVersion === 4) return isPrivateOrReservedIpv4(cleanHost);
  if (ipVersion === 6) return isPrivateOrReservedIpv6(cleanHost);

  return false;
}

export interface ParsedValidatedUrl {
  parsed: URL;
  normalizedUrl: string;
  hostname: string;
  protocol: string;
  tld: string;
  isPublicRoutable: boolean;
}

export function parseAndValidateUrl(rawUrl: string): ParsedValidatedUrl {
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    throw new AppError('URL is required', 400, 'VALIDATION_ERROR', [
      { field: 'url', message: 'URL cannot be empty' },
    ]);
  }

  if (/[\u0000-\u001F\u007F\s]/.test(trimmed)) {
    throw new AppError('Invalid URL characters', 400, 'VALIDATION_ERROR', [
      { field: 'url', message: 'URL must not contain control characters or whitespace' },
    ]);
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new AppError('Invalid URL format', 400, 'VALIDATION_ERROR', [
      { field: 'url', message: 'Please provide a valid URL starting with http:// or https://' },
    ]);
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new AppError('Unsupported URL protocol', 400, 'VALIDATION_ERROR', [
      { field: 'url', message: 'Only http:// and https:// URLs are supported' },
    ]);
  }

  const hostname = parsed.hostname.toLowerCase();
  if (!hostname || hostname.length > 253) {
    throw new AppError('Invalid URL hostname', 400, 'VALIDATION_ERROR', [
      { field: 'url', message: 'URL hostname is missing or exceeds maximum length' },
    ]);
  }

  const labels = hostname.split('.').filter(Boolean);
  const tld = labels.length > 1 ? labels[labels.length - 1] : '';
  const isPublicRoutable = !isPrivateOrInternalHostname(hostname) && labels.length >= 2;

  return {
    parsed,
    normalizedUrl: parsed.toString(),
    hostname,
    protocol: parsed.protocol,
    tld,
    isPublicRoutable,
  };
}

export function inspectUrlCharacteristics(validated: ParsedValidatedUrl): {
  details: UrlInspectionDetails;
  indicators: AnalysisIndicator[];
} {
  const { parsed, normalizedUrl, hostname, protocol, tld, isPublicRoutable } = validated;
  const suspiciousCharacteristics: string[] = [];
  const indicators: AnalysisIndicator[] = [];

  if (!isPublicRoutable) {
    suspiciousCharacteristics.push('Private, loopback, or non-public hostname');
    indicators.push({
      id: 'url-private-host',
      category: 'url_structure',
      label: 'Non-Public / Internal Hostname',
      severity: 'medium',
      status: 'detected',
      source: 'deterministic',
      detail:
        'Hostname resolves to a local, private, or non-routable namespace; external reputation lookups skipped to prevent SSRF.',
    });
  }

  if (protocol === 'http:') {
    suspiciousCharacteristics.push('Unencrypted HTTP protocol');
    indicators.push({
      id: 'url-http-only',
      category: 'url_structure',
      label: 'Unencrypted Transport (HTTP)',
      severity: 'medium',
      status: 'detected',
      source: 'deterministic',
      detail: 'URL uses unencrypted http:// instead of HTTPS.',
    });
  } else {
    indicators.push({
      id: 'url-https-transport',
      category: 'url_structure',
      label: 'HTTPS Transport Protocol',
      severity: 'info',
      status: 'clear',
      source: 'deterministic',
      detail: 'URL specifies encrypted HTTPS transport (note: phishing sites also frequently use HTTPS).',
    });
  }

  if (parsed.username || parsed.password) {
    suspiciousCharacteristics.push('Embedded credentials / @ userinfo obfuscation');
    indicators.push({
      id: 'url-userinfo-obfuscation',
      category: 'url_structure',
      label: 'Embedded @ Userinfo Obfuscation',
      severity: 'high',
      status: 'detected',
      source: 'deterministic',
      detail:
        'URL embeds userinfo before "@" which can disguise the actual destination host.',
    });
  }

  const rawIpHost = hostname.replace(/^\[|\]$/g, '');
  if (net.isIP(rawIpHost) !== 0) {
    suspiciousCharacteristics.push('Direct IP address used instead of domain name');
    indicators.push({
      id: 'url-ip-literal',
      category: 'url_structure',
      label: 'Direct IP Address Host',
      severity: 'medium',
      status: 'detected',
      source: 'deterministic',
      detail: 'Uses a raw numeric IP address rather than a registered domain name.',
    });
  }

  if (hostname.includes('xn--')) {
    suspiciousCharacteristics.push('Punycode IDN encoding detected (xn--)');
    indicators.push({
      id: 'url-punycode',
      category: 'impersonation',
      label: 'Punycode / Internationalized Domain Encoding',
      severity: 'medium',
      status: 'detected',
      source: 'deterministic',
      detail:
        'Domain uses Punycode (xn--) encoding, which can occasionally conceal homoglyph characters.',
    });
  }

  const labelCount = hostname.split('.').filter(Boolean).length;
  if (labelCount >= 4) {
    suspiciousCharacteristics.push(`Deep subdomain nesting (${labelCount} labels)`);
    indicators.push({
      id: 'url-deep-subdomains',
      category: 'url_structure',
      label: 'Deep Subdomain Nesting',
      severity: 'low',
      status: 'detected',
      source: 'deterministic',
      detail: `Hostname contains ${labelCount} labels, a pattern sometimes used to hide the true root domain.`,
    });
  }

  if (URL_SHORTENERS.has(hostname)) {
    suspiciousCharacteristics.push('URL shortener obscures final destination');
    indicators.push({
      id: 'url-shortener',
      category: 'url_structure',
      label: 'URL Shortener Domain',
      severity: 'medium',
      status: 'detected',
      source: 'deterministic',
      detail: `Domain "${hostname}" is a link shortener; final redirect target is hidden without following it.`,
    });
  }

  if (tld && SUSPICIOUS_TLDS.has(tld)) {
    suspiciousCharacteristics.push(`High-abuse top-level domain (.${tld})`);
    indicators.push({
      id: 'url-suspicious-tld',
      category: 'url_structure',
      label: `Higher-Abuse TLD (.${tld})`,
      severity: 'low',
      status: 'detected',
      source: 'deterministic',
      detail: `Top-level domain ".${tld}" is a structural characteristic often seen in disposable campaigns, though legitimate sites also exist on it.`,
    });
  }

  for (const lookalike of BRAND_LOOKALIKE_PATTERNS) {
    if (lookalike.pattern.test(hostname)) {
      suspiciousCharacteristics.push(lookalike.note);
      indicators.push({
        id: `url-lookalike-${indicators.length}`,
        category: 'impersonation',
        label: 'Potential Brand Lookalike Hostname',
        severity: 'high',
        status: 'detected',
        source: 'deterministic',
        detail: `${lookalike.note} detected in hostname "${hostname}".`,
      });
    }
  }

  const pathAndQuery = `${parsed.pathname}${parsed.search}`.toLowerCase();
  const matchedKeywords = SENSITIVE_PATH_KEYWORDS.filter((kw) => pathAndQuery.includes(kw));
  if (matchedKeywords.length > 0) {
    suspiciousCharacteristics.push(
      `Sensitive action keywords in path/query (${matchedKeywords.slice(0, 4).join(', ')})`
    );
    indicators.push({
      id: 'url-sensitive-path',
      category: 'credential_harvesting',
      label: 'Sensitive Action Keywords in Path/Query',
      severity: 'low',
      status: 'detected',
      source: 'deterministic',
      detail: `URL path or query contains authentication/payment terms: ${matchedKeywords.slice(0, 5).join(', ')}.`,
    });
  }

  return {
    details: {
      normalizedUrl,
      hostname,
      protocol,
      tld,
      isPublicRoutable,
      suspiciousCharacteristics,
    },
    indicators,
  };
}

const TEXT_URL_REGEX = /https?:\/\/[^\s<>"'`)\]]+/gi;

export function extractUrlsFromText(text: string): string[] {
  const matches = text.match(TEXT_URL_REGEX) ?? [];
  const seen = new Set<string>();

  for (const raw of matches) {
    const cleaned = raw.replace(/[.,;:!?]+$/, '');
    try {
      const parsed = new URL(cleaned);
      if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
        seen.add(parsed.toString());
      }
    } catch {
      // Ignore malformed trailing fragments
    }
  }

  return Array.from(seen).slice(0, 10);
}
