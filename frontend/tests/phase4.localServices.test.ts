import { describe, expect, it } from 'vitest';
import {
  LocalStorageCommunityAdapter,
  normalizeCommunityReportUrl,
} from '../src/services/communityReportService';
import {
  clearScanHistory,
  computeLocalDashboardSummary,
  deleteHistoryEntry,
  HISTORY_STORAGE_KEY,
  loadScanHistory,
  queryHistoryRecords,
  saveReportToHistory,
} from '../src/services/localHistoryService';
import { buildPdfReportDocument } from '../src/services/pdfReportService';
import {
  clearPreferences,
  loadPreferences,
  PREFERENCES_STORAGE_KEY,
  savePreferences,
} from '../src/services/preferencesService';
import type { LiveAnalysisReport } from '../src/types/scan.types';
import { localizeReportView } from '../src/utils/localization';

class MemoryStorage implements Storage {
  private map = new Map<string, string>();
  private failSetOnQuota: boolean;

  constructor(options?: { failSetOnQuota?: boolean }) {
    this.failSetOnQuota = Boolean(options?.failSetOnQuota);
  }

  get length(): number {
    return this.map.size;
  }

  clear(): void {
    this.map.clear();
  }

  getItem(key: string): string | null {
    return this.map.get(key) ?? null;
  }

  key(index: number): string | null {
    return Array.from(this.map.keys())[index] ?? null;
  }

  removeItem(key: string): void {
    this.map.delete(key);
  }

  setItem(key: string, value: string): void {
    if (this.failSetOnQuota) {
      throw new DOMException('Quota exceeded', 'QuotaExceededError');
    }
    this.map.set(key, value);
  }
}

function makeSampleLiveReport(overrides?: Partial<LiveAnalysisReport>): LiveAnalysisReport {
  return {
    success: true,
    scanId: 'SCN-P4TEST01',
    mode: 'combined',
    language: 'en',
    analyzedAt: '2026-12-06T12:00:00.000Z',
    targetPreview:
      'URGENT: Dear john.doe@example.com share OTP 482193 password=SuperSecret99 at https://phish.example/login?token=abc',
    riskScore: 80,
    riskLevel: 'CRITICAL',
    categories: ['Phishing', 'OTP theft', 'Financial fraud', 'Brand impersonation'],
    confidence: {
      level: 'HIGH',
      explanation: 'Confidence is HIGH with 4 of 4 sources responding across 3 independent groups.',
      factors: {
        evidenceQuality: 'HIGH',
        independentSourcesCount: 3,
        availableSourcesCount: 4,
        totalApplicableSources: 4,
        agreement: 'AGREE',
        supportingEvidenceCount: 5,
      },
    },
    verificationStatus: 'VERIFIED_THREAT',
    indicators: [
      {
        id: 'ind-sb',
        source: 'safe_browsing',
        category: 'reputation',
        signalBucket: 'confirmed_malicious_url',
        indicator: 'Safe Browsing v5 Match',
        description: 'Matched SOCIAL_ENGINEERING on https://phish.example/login?token=abc',
        severity: 'critical',
        verificationStatus: 'CONFIRMED_THREAT',
        supportingEvidence: ['https://phish.example/login?token=abc'],
        whereAppeared: 'URL Reputation Check',
        highlight: true,
      },
      {
        id: 'ind-otp',
        source: 'deterministic',
        corroboratedBy: ['deterministic', 'gemini'],
        category: 'otp_theft',
        signalBucket: 'otp_or_credential_theft',
        indicator: 'OTP & Password Harvesting',
        description: 'Asks victim john.doe@example.com for OTP 482193 and password=SuperSecret99',
        severity: 'high',
        verificationStatus: 'SUSPICIOUS_INDICATOR',
        supportingEvidence: ['Share OTP 482193 and password=SuperSecret99 immediately'],
        whereAppeared: 'Message Body',
      },
    ],
    evidence: [
      {
        id: 'ev-sb',
        source: 'safe_browsing',
        label: 'Google Safe Browsing v5 Threat Match',
        value: 'SOCIAL_ENGINEERING on https://phish.example/login',
        verificationStatus: 'CONFIRMED_THREAT',
        highlight: true,
      },
      {
        id: 'ev-quote',
        source: 'gemini',
        label: 'Verbatim Evidence Quote',
        value: 'Dear john.doe@example.com share OTP 482193 immediately',
        verificationStatus: 'SUSPICIOUS_INDICATOR',
      },
    ],
    indicatorExplanations: [
      {
        indicatorId: 'ind-otp',
        indicator: 'OTP & Password Harvesting',
        verificationStatus: 'SUSPICIOUS_INDICATOR',
        whatWasDetected: 'Solicits OTP 482193 and password=SuperSecret99 from john.doe@example.com',
        whereItAppeared: 'Message Body',
        whySuspicious: 'OTPs and passwords allow immediate unauthorized account takeover.',
        supportingEvidence: ['Quote with OTP 482193'],
        whatRemainsUncertain: 'Verify through official channels.',
      },
    ],
    summary: 'Critical phishing & financial fraud risk targeting john.doe@example.com with OTP 482193.',
    explanation:
      'Message requested OTP 482193 and password=SuperSecret99 while linking to a confirmed phishing URL.',
    recommendations: [
      'Do not click suspicious links.',
      'If financial fraud has occurred in India, call 1930 and report at https://cybercrime.gov.in.',
    ],
    sourceStatuses: {
      deterministic: { status: 'completed', message: 'Rule checks finished.' },
      gemini: { status: 'completed', model: 'gemini-3.5-flash-lite', message: 'Completed' },
      safeBrowsing: { status: 'matched', threats: ['SOCIAL_ENGINEERING'], message: 'Matched' },
      virusTotal: { status: 'not_configured', message: 'Optional key missing' },
      urlHaus: { status: 'no_match', message: 'Not listed' },
      phishTank: { status: 'no_match', message: 'Not listed' },
    },
    scoreBreakdown: [
      {
        bucket: 'confirmed_malicious_url',
        label: 'Confirmed Malicious URL Reputation',
        points: 40,
        maxWeight: 40,
        matchedIndicators: ['Safe Browsing v5 Match'],
      },
      {
        bucket: 'otp_or_credential_theft',
        label: 'OTP or Credential Theft',
        points: 20,
        maxWeight: 20,
        matchedIndicators: ['OTP & Password Harvesting'],
      },
    ],
    scoringMethodologyNote: 'Deterministic weighted signal index (0-100), not probability of fraud.',
    extractedText: 'SECRET SCREENSHOT OCR TEXT WITH OTP 482193',
    urlDetails: {
      normalizedUrl: 'https://phish.example/login?token=abc',
      hostname: 'phish.example',
      protocol: 'https:',
      tld: 'example',
      isPublicRoutable: true,
      suspiciousCharacteristics: [],
    },
    emailDetails: {
      senderAddress: 'victim@company.example',
      senderDomain: 'company.example',
      displayName: 'PayPal Support',
      displayNameMismatch: true,
      replyToAddress: 'scammer@evil.example',
      replyToMismatch: true,
      subject: 'Private salary reset OTP 482193',
      embeddedUrls: ['https://phish.example/login?token=abc'],
      authenticationStatus: 'unverified_from_pasted_content',
      parsedFromEml: false,
    },
    ...overrides,
  };
}

describe('Phase 4 Browser-Local Persistence, Privacy, Multilingual & PDF Services', () => {
  it('persists sanitized scan history to localStorage without storing messages, OTPs, passwords, emails, or screenshot OCR', () => {
    const storage = new MemoryStorage();
    const liveReport = makeSampleLiveReport();

    const saveResult = saveReportToHistory(liveReport, storage);
    expect(saveResult.storageError).toBeUndefined();
    expect(saveResult.records).toHaveLength(1);

    const rawSerialized = storage.getItem(HISTORY_STORAGE_KEY) ?? '';
    expect(rawSerialized).not.toContain('482193');
    expect(rawSerialized).not.toContain('SuperSecret99');
    expect(rawSerialized).not.toContain('john.doe@example.com');
    expect(rawSerialized).not.toContain('victim@company.example');
    expect(rawSerialized).not.toContain('scammer@evil.example');
    expect(rawSerialized).not.toContain('SECRET SCREENSHOT OCR TEXT');
    expect(rawSerialized).not.toContain('Private salary reset');
    expect(rawSerialized).not.toContain('token=abc');
    expect(rawSerialized).toContain('SCN-P4TEST01');
    expect(rawSerialized).toContain('VERIFIED_THREAT');

    // Verify reloads cleanly from storage
    const reloaded = loadScanHistory(storage);
    expect(reloaded.recoveredCorruptedCount).toBe(0);
    expect(reloaded.records).toHaveLength(1);
    expect(reloaded.records[0].scanId).toBe('SCN-P4TEST01');
    expect(reloaded.records[0].emailMetadata?.senderDomain).toBe('company.example');
  });

  it('recovers gracefully from corrupted JSON, malformed records, and storage quota errors', () => {
    const storage = new MemoryStorage();
    storage.setItem(HISTORY_STORAGE_KEY, '{not-valid-json');
    const fromBadJson = loadScanHistory(storage);
    expect(fromBadJson.records).toEqual([]);
    expect(fromBadJson.recoveredCorruptedCount).toBe(1);
    expect(fromBadJson.storageError).toBeTruthy();

    // Mixed valid + corrupted entry
    const valid = saveReportToHistory(makeSampleLiveReport({ scanId: 'SCN-VALID1' }), storage).record;
    storage.setItem(HISTORY_STORAGE_KEY, JSON.stringify([valid, { broken: true }]));
    const mixed = loadScanHistory(storage);
    expect(mixed.records).toHaveLength(1);
    expect(mixed.records[0].scanId).toBe('SCN-VALID1');
    expect(mixed.recoveredCorruptedCount).toBe(1);

    // Quota error does not throw
    const quotaStorage = new MemoryStorage({ failSetOnQuota: true });
    const quotaSave = saveReportToHistory(makeSampleLiveReport(), quotaStorage);
    expect(quotaSave.storageError).toContain('quota exceeded');
  });

  it('computes accurate local dashboard KPIs & scan-type distributions with zero fake baseline numbers', () => {
    const emptySummary = computeLocalDashboardSummary([]);
    expect(emptySummary.totalScans).toBe(0);
    expect(emptySummary.confirmedThreats).toBe(0);
    expect(emptySummary.highRiskScans).toBe(0);
    expect(emptySummary.averageRiskScore).toBe(0);
    expect(emptySummary.riskDistribution.every((d) => d.count === 0)).toBe(true);
    expect(emptySummary.scanTypeDistribution.every((d) => d.count === 0)).toBe(true);

    const storage = new MemoryStorage();
    saveReportToHistory(
      makeSampleLiveReport({
        scanId: 'SCN-1',
        mode: 'url',
        riskScore: 80,
        riskLevel: 'CRITICAL',
        verificationStatus: 'VERIFIED_THREAT',
      }),
      storage
    );
    saveReportToHistory(
      makeSampleLiveReport({
        scanId: 'SCN-2',
        mode: 'message',
        riskScore: 55,
        riskLevel: 'HIGH',
        verificationStatus: 'SUSPICIOUS_UNVERIFIED',
      }),
      storage
    );
    saveReportToHistory(
      makeSampleLiveReport({
        scanId: 'SCN-3',
        mode: 'email',
        riskScore: 10,
        riskLevel: 'LOW',
        verificationStatus: 'NO_KNOWN_THREAT_FOUND',
      }),
      storage
    );

    const { records } = loadScanHistory(storage);
    const summary = computeLocalDashboardSummary(records);

    expect(summary.totalScans).toBe(3);
    expect(summary.confirmedThreats).toBe(1);
    expect(summary.highRiskScans).toBe(2);
    expect(summary.averageRiskScore).toBe(Math.round((80 + 55 + 10) / 3));

    const urlType = summary.scanTypeDistribution.find((s) => s.mode === 'url');
    expect(urlType?.count).toBe(1);
    expect(urlType?.highRiskOrConfirmed).toBe(1);

    const emailType = summary.scanTypeDistribution.find((s) => s.mode === 'email');
    expect(emailType?.count).toBe(1);
    expect(emailType?.highRiskOrConfirmed).toBe(0);
  });

  it('supports search, filter, sort, single deletion, and clear all on local history records', () => {
    const storage = new MemoryStorage();
    saveReportToHistory(
      makeSampleLiveReport({
        scanId: 'SCN-ALPHA',
        mode: 'message',
        analyzedAt: '2026-12-06T10:00:00.000Z',
        riskScore: 20,
        riskLevel: 'LOW',
        verificationStatus: 'NO_KNOWN_THREAT_FOUND',
        categories: [],
      }),
      storage
    );
    saveReportToHistory(
      makeSampleLiveReport({
        scanId: 'SCN-BETA',
        mode: 'url',
        analyzedAt: '2026-12-06T12:00:00.000Z',
        riskScore: 85,
        riskLevel: 'CRITICAL',
        verificationStatus: 'VERIFIED_THREAT',
        categories: ['Phishing'],
      }),
      storage
    );

    const all = loadScanHistory(storage).records;
    expect(
      queryHistoryRecords(all, {
        query: 'BETA',
        mode: 'all',
        riskLevel: 'all',
        verificationStatus: 'all',
        sortBy: 'newest',
      }).map((r) => r.scanId)
    ).toEqual(['SCN-BETA']);

    expect(
      queryHistoryRecords(all, {
        query: '',
        mode: 'all',
        riskLevel: 'all',
        verificationStatus: 'all',
        sortBy: 'lowest_risk',
      }).map((r) => r.scanId)
    ).toEqual(['SCN-ALPHA', 'SCN-BETA']);

    const afterDelete = deleteHistoryEntry('SCN-ALPHA', storage).records;
    expect(afterDelete.map((r) => r.scanId)).toEqual(['SCN-BETA']);

    expect(clearScanHistory(storage)).toEqual([]);
    expect(loadScanHistory(storage).records).toEqual([]);
  });

  it('switches explanations cleanly between English, Hindi, and Hinglish without changing scores or machine-readable evidence', () => {
    const report = makeSampleLiveReport();

    const hi = localizeReportView(report, 'hi');
    expect(hi.explanation).toMatch(/[\u0900-\u097F]/);
    expect(hi.recommendations.some((r) => r.includes('1930') && r.includes('cybercrime.gov.in'))).toBe(
      true
    );

    const hinglish = localizeReportView(report, 'hinglish');
    expect(hinglish.explanation.toLowerCase()).toContain('scan');
    expect(
      hinglish.recommendations.some(
        (r) => r.includes('1930') && r.includes('cybercrime.gov.in')
      )
    ).toBe(true);

    // Core report classifications, score, and evidence remain untouched
    expect(report.riskScore).toBe(80);
    expect(report.riskLevel).toBe('CRITICAL');
    expect(report.verificationStatus).toBe('VERIFIED_THREAT');
    expect(report.categories).toEqual(['Phishing', 'OTP theft', 'Financial fraud', 'Brand impersonation']);
    expect(report.evidence).toHaveLength(2);
  });

  it('builds downloadable PDF security reports across English, Hindi, and Hinglish without throwing', () => {
    const report = makeSampleLiveReport();

    for (const lang of ['en', 'hi', 'hinglish'] as const) {
      const built = buildPdfReportDocument(report, lang);
      expect(built.filename).toBe('ScamShield-Report-SCN-P4TEST01.pdf');
      expect(built.doc.getNumberOfPages()).toBeGreaterThanOrEqual(1);
      const buffer = built.doc.output('arraybuffer');
      expect(buffer.byteLength).toBeLessThan(250_000);
      if (lang === 'en' || lang === 'hinglish') {
        expect(built.usedUnicodeRaster).toBe(false);
      }
      const header = new TextDecoder().decode(new Uint8Array(buffer).slice(0, 7));
      expect(header).toBe('%PDF-1.');
    }
  });

  it('enforces UNVERIFIED status and browser-local storage adapter rules for anonymous URL reporting', () => {
    const storage = new MemoryStorage();
    const adapter = new LocalStorageCommunityAdapter(storage);

    const descriptor = adapter.describe();
    expect(descriptor.scope).toBe('browser_local_only');
    expect(descriptor.persistsGlobally).toBe(false);
    expect(descriptor.defaultVerificationStatus).toBe('UNVERIFIED');

    expect(() => normalizeCommunityReportUrl('javascript:alert(1)')).toThrow();
    expect(() => normalizeCommunityReportUrl('http://localhost:3000/test')).toThrow();

    const submitted = adapter.submit({
      url: 'https://user:pass@fake-bank.example/verify?otp=123456',
      category: 'Phishing',
      notes: 'Sent to user@example.com with OTP 987654',
    });

    expect(submitted.report.verificationStatus).toBe('UNVERIFIED');
    expect(submitted.report.storageScope).toBe('browser_local_only');
    expect(submitted.report.url).toBe('https://fake-bank.example/verify?[redacted-query]');
    expect(submitted.report.notes).not.toContain('987654');
    expect(submitted.report.notes).not.toContain('user@example.com');

    expect(adapter.list().reports).toHaveLength(1);
    adapter.remove(submitted.report.id);
    expect(adapter.list().reports).toHaveLength(0);

    adapter.submit({ url: 'https://malicious.example/apk', category: 'Malware / APK' });
    adapter.clear();
    expect(adapter.list().reports).toHaveLength(0);
  });

  it('saves, recovers, and clears user preferences safely', () => {
    const storage = new MemoryStorage();
    savePreferences(
      { explanationLanguage: 'hinglish', enableVirusTotalByDefault: false },
      storage
    );
    const loaded = loadPreferences(storage);
    expect(loaded.preferences.explanationLanguage).toBe('hinglish');
    expect(loaded.preferences.enableVirusTotalByDefault).toBe(false);

    storage.setItem(PREFERENCES_STORAGE_KEY, 'corrupted');
    const recovered = loadPreferences(storage);
    expect(recovered.recoveredFromError).toBe(true);
    expect(recovered.preferences.explanationLanguage).toBe('en');

    const cleared = clearPreferences(storage);
    expect(cleared.explanationLanguage).toBe('en');
    expect(cleared.enableVirusTotalByDefault).toBe(true);
  });
});
