import { redactSensitiveText } from '@/services/localHistoryService';
import type { CommunityUrlCategory, CommunityUrlReport } from '@/types/scan.types';

export const COMMUNITY_REPORTS_STORAGE_KEY = 'scamshield.community_reports.v1';
const MAX_COMMUNITY_REPORTS = 50;

export const COMMUNITY_URL_CATEGORIES: ReadonlyArray<CommunityUrlCategory> = [
  'Phishing',
  'Fake Offer / Store',
  'Impersonation',
  'Malware / APK',
  'Financial / UPI Scam',
  'Suspicious Other',
];

export interface SubmitCommunityUrlInput {
  url: string;
  category: CommunityUrlCategory;
  notes?: string;
}

export interface CommunityStorageDescriptor {
  adapterName: string;
  scope: 'browser_local_only';
  persistsGlobally: false;
  defaultVerificationStatus: 'UNVERIFIED';
  storageKey: string;
  documentationNote: string;
}

/**
 * Storage adapter contract for anonymous suspicious URL submissions.
 *
 * Phase 4 binds to `LocalStorageCommunityAdapter` (`browser_local_only`).
 * Every submission is forced to `verificationStatus: 'UNVERIFIED'`, and no global
 * persistence or cross-user community intelligence is claimed. A future Phase 5
 * server-backed implementation can replace `defaultCommunityStorageAdapter` behind
 * this exact contract without changing UI components.
 */
export interface CommunityReportStorageAdapter {
  describe(): CommunityStorageDescriptor;
  list(): { reports: CommunityUrlReport[]; recoveredCorruptedCount: number; storageError?: string };
  submit(input: SubmitCommunityUrlInput): { report: CommunityUrlReport; storageError?: string };
  remove(id: string): CommunityUrlReport[];
  clear(): void;
}

const PRIVATE_HOST_REGEX =
  /^(localhost|127\.|10\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.|0\.0\.0\.0|\[::1\])/i;

export function normalizeCommunityReportUrl(rawInput: string): {
  sanitizedUrl: string;
  hostname: string;
} {
  const trimmed = rawInput.trim();
  if (!trimmed) {
    throw new Error('Please enter a suspicious URL to report.');
  }

  const withScheme = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;

  let parsed: URL;
  try {
    parsed = new URL(withScheme);
  } catch {
    throw new Error('Please enter a valid http:// or https:// URL.');
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('Only http:// and https:// URLs can be reported.');
  }

  const hostname = parsed.hostname.toLowerCase();
  if (!hostname || !hostname.includes('.') || PRIVATE_HOST_REGEX.test(hostname)) {
    throw new Error('Please enter a public domain or website URL rather than a local/private host.');
  }

  // Strip embedded username/password credentials and sensitive query strings before storage
  parsed.username = '';
  parsed.password = '';
  const queryMarker = parsed.search ? '?[redacted-query]' : '';
  const pathPart = parsed.pathname === '/' ? '' : parsed.pathname;

  return {
    sanitizedUrl: `${parsed.protocol}//${hostname}${pathPart}${queryMarker}`,
    hostname,
  };
}

function getSafeStorage(): Storage | null {
  try {
    if (typeof window !== 'undefined' && window.localStorage) {
      return window.localStorage;
    }
  } catch {
    return null;
  }
  return null;
}

function isValidCommunityReport(value: unknown): value is CommunityUrlReport {
  if (!value || typeof value !== 'object') return false;
  const candidate = value as Partial<CommunityUrlReport>;
  return (
    typeof candidate.id === 'string' &&
    candidate.id.length > 0 &&
    typeof candidate.url === 'string' &&
    typeof candidate.hostname === 'string' &&
    typeof candidate.category === 'string' &&
    (COMMUNITY_URL_CATEGORIES as readonly string[]).includes(candidate.category) &&
    typeof candidate.reportedAt === 'string' &&
    candidate.verificationStatus === 'UNVERIFIED' &&
    candidate.storageScope === 'browser_local_only'
  );
}

function generateCommunityReportId(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return `RPT-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
  }
  return `RPT-${Date.now().toString(36).toUpperCase()}`;
}

export class LocalStorageCommunityAdapter implements CommunityReportStorageAdapter {
  private readonly storage: Storage | null;

  constructor(storage?: Storage | null) {
    this.storage = storage === undefined ? getSafeStorage() : storage;
  }

  describe(): CommunityStorageDescriptor {
    return {
      adapterName: 'LocalStorageCommunityAdapter (Phase 4)',
      scope: 'browser_local_only',
      persistsGlobally: false,
      defaultVerificationStatus: 'UNVERIFIED',
      storageKey: COMMUNITY_REPORTS_STORAGE_KEY,
      documentationNote:
        'Submissions remain strictly in this browser localStorage marked UNVERIFIED. No remote server database or global community feed is connected in Phase 4.',
    };
  }

  list(): { reports: CommunityUrlReport[]; recoveredCorruptedCount: number; storageError?: string } {
    if (!this.storage) {
      return {
        reports: [],
        recoveredCorruptedCount: 0,
        storageError: 'Browser localStorage is unavailable.',
      };
    }

    try {
      const raw = this.storage.getItem(COMMUNITY_REPORTS_STORAGE_KEY);
      if (!raw) {
        return { reports: [], recoveredCorruptedCount: 0 };
      }

      const parsed: unknown = JSON.parse(raw);
      if (!Array.isArray(parsed)) {
        this.storage.removeItem(COMMUNITY_REPORTS_STORAGE_KEY);
        return {
          reports: [],
          recoveredCorruptedCount: 1,
          storageError: 'Corrupted local community report data was reset.',
        };
      }

      const valid: CommunityUrlReport[] = [];
      let corrupted = 0;

      for (const item of parsed) {
        if (isValidCommunityReport(item)) {
          valid.push(item);
        } else {
          corrupted += 1;
        }
      }

      if (corrupted > 0) {
        this.writeReports(valid);
      }

      return { reports: valid, recoveredCorruptedCount: corrupted };
    } catch {
      try {
        this.storage.removeItem(COMMUNITY_REPORTS_STORAGE_KEY);
      } catch {
        // Ignore cleanup failure
      }
      return {
        reports: [],
        recoveredCorruptedCount: 1,
        storageError: 'Corrupted local community report JSON was cleared safely.',
      };
    }
  }

  submit(input: SubmitCommunityUrlInput): {
    report: CommunityUrlReport;
    storageError?: string;
  } {
    const { sanitizedUrl, hostname } = normalizeCommunityReportUrl(input.url);
    const cleanedNotes = input.notes?.trim()
      ? redactSensitiveText(input.notes.trim(), 240)
      : undefined;

    const entry: CommunityUrlReport = {
      id: generateCommunityReportId(),
      url: sanitizedUrl,
      hostname,
      category: input.category,
      ...(cleanedNotes ? { notes: cleanedNotes } : {}),
      reportedAt: new Date().toISOString(),
      verificationStatus: 'UNVERIFIED',
      storageScope: 'browser_local_only',
    };

    const { reports } = this.list();
    const next = [entry, ...reports].slice(0, MAX_COMMUNITY_REPORTS);
    const storageError = this.writeReports(next);

    return {
      report: entry,
      ...(storageError ? { storageError } : {}),
    };
  }

  remove(id: string): CommunityUrlReport[] {
    const { reports } = this.list();
    const next = reports.filter((item) => item.id !== id);
    this.writeReports(next);
    return next;
  }

  clear(): void {
    if (!this.storage) return;
    try {
      this.storage.removeItem(COMMUNITY_REPORTS_STORAGE_KEY);
    } catch {
      // Ignore cleanup error
    }
  }

  private writeReports(reports: CommunityUrlReport[]): string | undefined {
    if (!this.storage) {
      return 'Browser localStorage is unavailable; report cannot persist across page refreshes.';
    }

    try {
      this.storage.setItem(COMMUNITY_REPORTS_STORAGE_KEY, JSON.stringify(reports));
      return undefined;
    } catch {
      return 'Browser storage quota exceeded; unable to save community report locally.';
    }
  }
}

export const defaultCommunityStorageAdapter = new LocalStorageCommunityAdapter();
