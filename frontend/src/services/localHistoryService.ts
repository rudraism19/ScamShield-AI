import type {
  DashboardSummary,
  EvidenceCardItem,
  EvidenceFinding,
  ExplanationLanguage,
  HistoryQueryFilters,
  IndicatorExplanation,
  LiveAnalysisReport,
  LocalRiskDistributionItem,
  RiskLevel,
  ScanMode,
  ScanTypeDistributionItem,
  StoredScanRecord,
  VerificationStatus,
} from '@/types/scan.types';

export const HISTORY_STORAGE_KEY = 'scamshield.history.v1';
const MAX_STORED_RECORDS = 100;

const VALID_MODES: ReadonlyArray<ScanMode> = [
  'message',
  'url',
  'email',
  'screenshot',
  'combined',
];
const VALID_LANGUAGES: ReadonlyArray<ExplanationLanguage> = ['en', 'hi', 'hinglish'];
const VALID_RISK_LEVELS: ReadonlyArray<RiskLevel> = ['LOW', 'MODERATE', 'HIGH', 'CRITICAL'];
const VALID_VERIFICATION_STATUSES: ReadonlyArray<VerificationStatus> = [
  'VERIFIED_THREAT',
  'SUSPICIOUS_UNVERIFIED',
  'NO_KNOWN_THREAT_FOUND',
  'INCONCLUSIVE',
];

const RISK_LEVEL_COLOR_MAP: Record<RiskLevel, { label: string; color: string }> = {
  LOW: { label: 'Low', color: '#10B981' },
  MODERATE: { label: 'Moderate', color: '#F59E0B' },
  HIGH: { label: 'High', color: '#F97316' },
  CRITICAL: { label: 'Critical', color: '#EF4444' },
};

const SCAN_MODE_LABEL_MAP: Record<ScanMode, string> = {
  message: 'Message',
  url: 'URL',
  email: 'Email',
  screenshot: 'Screenshot',
  combined: 'Combined',
};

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

/**
 * Scrubs OTPs, PINs, passwords, bearer tokens, email addresses, URL credentials,
 * URL query strings, and long verbatim quoted user snippets before browser persistence.
 */
export function redactSensitiveText(input: string, maxLength = 420): string {
  if (!input) return '';

  let sanitized = input
    // Strip URL userinfo (https://user:pass@host)
    .replace(/(https?:\/\/)([^\s/@:]+:[^\s/@]+@)/gi, '$1')
    // Strip URL query strings and fragments which may carry session tokens or OTPs
    .replace(/(https?:\/\/[^\s?#]+)(\?[^\s#]*)?(#[^\s]*)?/gi, (_, originAndPath: string, q?: string) =>
      q ? `${originAndPath}?[redacted-query]` : originAndPath
    )
    // Scrub email addresses
    .replace(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/gi, '[redacted-email]')
    // Scrub explicit secret / OTP / password key-value fragments
    .replace(
      /\b(otp|pin|cvv|password|passwd|passcode|token|secret)\b\s*[:=\-]?\s*([^\s,;]+)/gi,
      (_, key: string) => `${key}: [redacted]`
    )
    // Scrub standalone 4-16 digit numbers (OTPs, cards, phones, SSN/Aadhaar-like tokens)
    .replace(/\b\d{4,16}\b/g, '[redacted-number]');

  sanitized = sanitized.replace(/\s+/g, ' ').trim();
  if (sanitized.length > maxLength) {
    return `${sanitized.slice(0, maxLength - 3)}...`;
  }
  return sanitized;
}

function sanitizeUrlForMetadata(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl);
    const cleanPath = parsed.pathname === '/' ? '' : parsed.pathname;
    const queryTag = parsed.search ? '?[redacted-query]' : '';
    return `${parsed.protocol}//${parsed.hostname}${cleanPath}${queryTag}`;
  } catch {
    return redactSensitiveText(rawUrl, 120);
  }
}

export function buildRedactedTargetLabel(report: LiveAnalysisReport): string {
  switch (report.mode) {
    case 'url': {
      const host = report.urlDetails?.hostname;
      return host ? `URL • ${host}` : 'URL inspection (sanitized)';
    }
    case 'email': {
      const domain = report.emailDetails?.senderDomain;
      return domain
        ? `Email • sender domain ${domain} (contents omitted)`
        : 'Email inspection (contents omitted)';
    }
    case 'screenshot':
      return 'Screenshot inspection (image and OCR omitted)';
    case 'combined': {
      const parts: string[] = [];
      if (report.urlDetails?.hostname) {
        parts.push(`host: ${report.urlDetails.hostname}`);
      }
      if (report.emailDetails?.senderDomain) {
        parts.push(`domain: ${report.emailDetails.senderDomain}`);
      }
      const suffix = parts.length > 0 ? ` (${parts.join(', ')})` : '';
      return `Combined multi-artifact scan${suffix} — raw inputs omitted`;
    }
    case 'message':
    default:
      return 'Message inspection (text and OTPs omitted)';
  }
}

function isSensitiveEvidenceCard(item: EvidenceCardItem): boolean {
  const labelLower = item.label.toLowerCase();
  return (
    labelLower.includes('verbatim') ||
    labelLower.includes('excerpt') ||
    labelLower.includes('ocr') ||
    labelLower.includes('subject') ||
    labelLower.includes('sender email') ||
    labelLower.includes('reply-to')
  );
}

function sanitizeEvidenceCards(cards: EvidenceCardItem[]): EvidenceCardItem[] {
  const filtered = cards
    .filter((item) => !isSensitiveEvidenceCard(item))
    .map((item) => ({
      ...item,
      value: redactSensitiveText(item.value, 180),
    }));

  if (filtered.length > 0) {
    return filtered;
  }

  return [
    {
      id: 'ev-redacted-summary',
      source: 'deterministic',
      label: 'Privacy Redaction Notice',
      value: 'Verbatim user text excluded from browser localStorage; only signal metadata saved.',
      verificationStatus: 'NO_KNOWN_THREAT',
    },
  ];
}

function sanitizeFindings(findings: EvidenceFinding[]): EvidenceFinding[] {
  return findings.map((f) => ({
    ...f,
    description: redactSensitiveText(f.description, 240),
    supportingEvidence:
      f.verificationStatus === 'CONFIRMED_THREAT' || f.source !== 'gemini'
        ? f.supportingEvidence.map((item) => redactSensitiveText(item, 140))
        : ['AI tactic signal logged (verbatim text omitted for local privacy)'],
  }));
}

function sanitizeIndicatorExplanations(
  items: IndicatorExplanation[]
): IndicatorExplanation[] {
  return items.map((exp) => ({
    ...exp,
    whatWasDetected: redactSensitiveText(exp.whatWasDetected, 240),
    whySuspicious: redactSensitiveText(exp.whySuspicious, 260),
    supportingEvidence: exp.supportingEvidence.map((item) =>
      redactSensitiveText(item, 140)
    ),
    whatRemainsUncertain: redactSensitiveText(exp.whatRemainsUncertain, 240),
  }));
}

export function sanitizeReportForStorage(report: LiveAnalysisReport): StoredScanRecord {
  const record: StoredScanRecord = {
    schemaVersion: 1,
    scanId: report.scanId,
    analyzedAt: report.analyzedAt,
    mode: report.mode,
    language: report.language,
    redactedTargetLabel: buildRedactedTargetLabel(report),
    riskScore: Math.max(0, Math.min(100, Math.round(report.riskScore))),
    riskLevel: report.riskLevel,
    categories: [...report.categories],
    verificationStatus: report.verificationStatus,
    confidence: {
      ...report.confidence,
      explanation: redactSensitiveText(report.confidence.explanation, 320),
    },
    indicators: sanitizeFindings(report.indicators),
    evidence: sanitizeEvidenceCards(report.evidence),
    indicatorExplanations: sanitizeIndicatorExplanations(report.indicatorExplanations),
    summary: redactSensitiveText(report.summary, 320),
    explanation: redactSensitiveText(report.explanation, 900),
    recommendations: report.recommendations.map((step) => redactSensitiveText(step, 260)),
    sourceStatuses: report.sourceStatuses,
    scoreBreakdown: report.scoreBreakdown,
    scoringMethodologyNote: report.scoringMethodologyNote,
  };

  if (report.urlDetails) {
    record.urlMetadata = {
      hostname: report.urlDetails.hostname,
      protocol: report.urlDetails.protocol,
      tld: report.urlDetails.tld,
      isPublicRoutable: report.urlDetails.isPublicRoutable,
      suspiciousCharacteristics: [...report.urlDetails.suspiciousCharacteristics],
      sanitizedLocation: sanitizeUrlForMetadata(report.urlDetails.normalizedUrl),
    };
  }

  if (report.emailDetails) {
    record.emailMetadata = {
      senderDomain: report.emailDetails.senderDomain,
      displayNameMismatch: report.emailDetails.displayNameMismatch,
      replyToMismatch: report.emailDetails.replyToMismatch,
      authenticationStatus: report.emailDetails.authenticationStatus,
      parsedFromEml: report.emailDetails.parsedFromEml,
    };
  }

  return record;
}

function isValidStoredRecord(value: unknown): value is StoredScanRecord {
  if (!value || typeof value !== 'object') return false;
  const r = value as Partial<StoredScanRecord>;
  return (
    r.schemaVersion === 1 &&
    typeof r.scanId === 'string' &&
    r.scanId.length > 0 &&
    typeof r.analyzedAt === 'string' &&
    !Number.isNaN(Date.parse(r.analyzedAt)) &&
    typeof r.mode === 'string' &&
    (VALID_MODES as readonly string[]).includes(r.mode) &&
    typeof r.language === 'string' &&
    (VALID_LANGUAGES as readonly string[]).includes(r.language) &&
    typeof r.redactedTargetLabel === 'string' &&
    typeof r.riskScore === 'number' &&
    Number.isFinite(r.riskScore) &&
    r.riskScore >= 0 &&
    r.riskScore <= 100 &&
    typeof r.riskLevel === 'string' &&
    (VALID_RISK_LEVELS as readonly string[]).includes(r.riskLevel) &&
    Array.isArray(r.categories) &&
    typeof r.verificationStatus === 'string' &&
    (VALID_VERIFICATION_STATUSES as readonly string[]).includes(r.verificationStatus) &&
    Boolean(r.confidence && typeof r.confidence.level === 'string') &&
    Array.isArray(r.indicators) &&
    Array.isArray(r.evidence) &&
    Array.isArray(r.indicatorExplanations) &&
    typeof r.summary === 'string' &&
    typeof r.explanation === 'string' &&
    Array.isArray(r.recommendations) &&
    Boolean(r.sourceStatuses && typeof r.sourceStatuses === 'object') &&
    Array.isArray(r.scoreBreakdown)
  );
}

function writeHistoryArray(
  records: StoredScanRecord[],
  storage: Storage | null
): { stored: StoredScanRecord[]; storageError?: string } {
  if (!storage) {
    return {
      stored: records,
      storageError: 'Browser localStorage is unavailable; scan kept only in active memory.',
    };
  }

  let candidate = records.slice(0, MAX_STORED_RECORDS);
  while (candidate.length > 0) {
    try {
      storage.setItem(HISTORY_STORAGE_KEY, JSON.stringify(candidate));
      return { stored: candidate };
    } catch {
      if (candidate.length === 1) {
        return {
          stored: records,
          storageError:
            'Browser localStorage quota exceeded; unable to persist additional history records.',
        };
      }
      candidate = candidate.slice(0, Math.max(1, Math.floor(candidate.length * 0.7)));
    }
  }

  try {
    storage.setItem(HISTORY_STORAGE_KEY, '[]');
  } catch {
    // Ignore error
  }
  return { stored: [] };
}

export function loadScanHistory(storage: Storage | null = getSafeStorage()): {
  records: StoredScanRecord[];
  recoveredCorruptedCount: number;
  storageError?: string;
} {
  if (!storage) {
    return {
      records: [],
      recoveredCorruptedCount: 0,
      storageError: 'Browser localStorage is unavailable in this environment.',
    };
  }

  try {
    const raw = storage.getItem(HISTORY_STORAGE_KEY);
    if (!raw) {
      return { records: [], recoveredCorruptedCount: 0 };
    }

    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) {
      storage.removeItem(HISTORY_STORAGE_KEY);
      return {
        records: [],
        recoveredCorruptedCount: 1,
        storageError: 'Corrupted local history format was reset cleanly.',
      };
    }

    const valid: StoredScanRecord[] = [];
    let corrupted = 0;

    for (const item of parsed) {
      if (isValidStoredRecord(item)) {
        valid.push(item);
      } else {
        corrupted += 1;
      }
    }

    if (corrupted > 0) {
      writeHistoryArray(valid, storage);
    }

    return {
      records: valid,
      recoveredCorruptedCount: corrupted,
    };
  } catch {
    try {
      storage.removeItem(HISTORY_STORAGE_KEY);
    } catch {
      // Ignore cleanup error
    }
    return {
      records: [],
      recoveredCorruptedCount: 1,
      storageError: 'Corrupted local history JSON was detected and cleared safely.',
    };
  }
}

export function saveReportToHistory(
  report: LiveAnalysisReport,
  storage: Storage | null = getSafeStorage()
): {
  record: StoredScanRecord;
  records: StoredScanRecord[];
  storageError?: string;
} {
  const sanitized = sanitizeReportForStorage(report);
  const { records: existing } = loadScanHistory(storage);
  const next = [sanitized, ...existing.filter((item) => item.scanId !== sanitized.scanId)];
  const result = writeHistoryArray(next, storage);
  return {
    record: sanitized,
    records: result.stored,
    storageError: result.storageError,
  };
}

export function deleteHistoryEntry(
  scanId: string,
  storage: Storage | null = getSafeStorage()
): { records: StoredScanRecord[]; storageError?: string } {
  const { records: existing } = loadScanHistory(storage);
  const next = existing.filter((item) => item.scanId !== scanId);
  const result = writeHistoryArray(next, storage);
  return {
    records: result.stored,
    storageError: result.storageError,
  };
}

export function clearScanHistory(storage: Storage | null = getSafeStorage()): StoredScanRecord[] {
  if (storage) {
    try {
      storage.removeItem(HISTORY_STORAGE_KEY);
    } catch {
      // Ignore cleanup failure
    }
  }
  return [];
}

export function computeLocalDashboardSummary(records: StoredScanRecord[]): DashboardSummary {
  const riskCounts: Record<RiskLevel, number> = {
    LOW: 0,
    MODERATE: 0,
    HIGH: 0,
    CRITICAL: 0,
  };

  const modeCounts: Record<ScanMode, { count: number; highRiskOrConfirmed: number }> = {
    message: { count: 0, highRiskOrConfirmed: 0 },
    url: { count: 0, highRiskOrConfirmed: 0 },
    email: { count: 0, highRiskOrConfirmed: 0 },
    screenshot: { count: 0, highRiskOrConfirmed: 0 },
    combined: { count: 0, highRiskOrConfirmed: 0 },
  };

  let confirmedThreats = 0;
  let highRiskScans = 0;
  let suspiciousUnverified = 0;
  let scoreSum = 0;

  for (const record of records) {
    scoreSum += record.riskScore;
    riskCounts[record.riskLevel] += 1;

    if (record.verificationStatus === 'VERIFIED_THREAT') {
      confirmedThreats += 1;
    } else if (record.verificationStatus === 'SUSPICIOUS_UNVERIFIED') {
      suspiciousUnverified += 1;
    }

    const isHighOrCritical =
      record.riskLevel === 'HIGH' || record.riskLevel === 'CRITICAL' || record.riskScore >= 50;
    if (isHighOrCritical) {
      highRiskScans += 1;
    }

    const modeSlot = modeCounts[record.mode];
    modeSlot.count += 1;
    if (isHighOrCritical || record.verificationStatus === 'VERIFIED_THREAT') {
      modeSlot.highRiskOrConfirmed += 1;
    }
  }

  const riskDistribution: LocalRiskDistributionItem[] = VALID_RISK_LEVELS.map((level) => ({
    level,
    label: RISK_LEVEL_COLOR_MAP[level].label,
    count: riskCounts[level],
    color: RISK_LEVEL_COLOR_MAP[level].color,
  }));

  const scanTypeDistribution: ScanTypeDistributionItem[] = VALID_MODES.map((mode) => ({
    mode,
    label: SCAN_MODE_LABEL_MAP[mode],
    count: modeCounts[mode].count,
    highRiskOrConfirmed: modeCounts[mode].highRiskOrConfirmed,
  }));

  return {
    totalScans: records.length,
    confirmedThreats,
    highRiskScans,
    suspiciousUnverified,
    averageRiskScore: records.length > 0 ? Math.round(scoreSum / records.length) : 0,
    riskDistribution,
    scanTypeDistribution,
  };
}

export function queryHistoryRecords(
  records: StoredScanRecord[],
  filters: HistoryQueryFilters
): StoredScanRecord[] {
  const normalizedQuery = filters.query.trim().toLowerCase();

  const filtered = records.filter((record) => {
    if (filters.mode !== 'all' && record.mode !== filters.mode) return false;
    if (filters.riskLevel !== 'all' && record.riskLevel !== filters.riskLevel) return false;
    if (
      filters.verificationStatus !== 'all' &&
      record.verificationStatus !== filters.verificationStatus
    ) {
      return false;
    }

    if (!normalizedQuery) return true;

    return (
      record.scanId.toLowerCase().includes(normalizedQuery) ||
      record.redactedTargetLabel.toLowerCase().includes(normalizedQuery) ||
      record.categories.some((cat) => cat.toLowerCase().includes(normalizedQuery)) ||
      record.summary.toLowerCase().includes(normalizedQuery)
    );
  });

  const sorted = [...filtered];
  sorted.sort((a, b) => {
    switch (filters.sortBy) {
      case 'oldest':
        return Date.parse(a.analyzedAt) - Date.parse(b.analyzedAt);
      case 'highest_risk':
        return b.riskScore - a.riskScore || Date.parse(b.analyzedAt) - Date.parse(a.analyzedAt);
      case 'lowest_risk':
        return a.riskScore - b.riskScore || Date.parse(b.analyzedAt) - Date.parse(a.analyzedAt);
      case 'newest':
      default:
        return Date.parse(b.analyzedAt) - Date.parse(a.analyzedAt);
    }
  });

  return sorted;
}

export function estimateLocalStorageBytes(
  keys: string[],
  storage: Storage | null = getSafeStorage()
): number {
  if (!storage) return 0;
  let total = 0;
  for (const key of keys) {
    try {
      const value = storage.getItem(key);
      if (value) {
        total += key.length + value.length;
      }
    } catch {
      // Ignore unavailable key read
    }
  }
  return total;
}
