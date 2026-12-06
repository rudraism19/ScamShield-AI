import { describe, expect, it, vi } from 'vitest';
import { classifyThreatCategories } from '../src/services/classification.service.js';
import { analyzeCombined } from '../src/services/combinedAnalysis.service.js';
import { assessConfidence } from '../src/services/confidence.service.js';
import { aggregateEvidence } from '../src/services/evidence.service.js';
import { analyzeMessage } from '../src/services/messageAnalysis.service.js';
import { createPhishTankService } from '../src/services/phishTank.service.js';
import { generateRecommendations } from '../src/services/recommendation.service.js';
import { unifiedReportSchema } from '../src/services/report.service.js';
import {
  calculateRiskScore,
  classifyRiskLevel,
} from '../src/services/riskScoring.service.js';
import { createUrlHausService } from '../src/services/urlHaus.service.js';
import { analyzeUrl } from '../src/services/urlAnalysis.service.js';
import type { EvidenceFinding } from '../src/types/analysis.types.js';

describe('Phase 3 Intelligent Risk Engine & Explainable AI', () => {
  it('scores known malicious URL evidence reliably with VERIFIED_THREAT and Malware/Phishing categories', async () => {
    const report = await analyzeUrl(
      { url: 'http://login-micros0ft-support.top/oauth2/verify', enableVirusTotal: true },
      {
        checkSafeBrowsing: async () => ({
          status: 'matched',
          threats: ['SOCIAL_ENGINEERING'],
          message: 'Safe Browsing v5 flagged SOCIAL_ENGINEERING.',
        }),
        checkVirusTotal: async () => ({
          status: 'completed',
          stats: { malicious: 12, suspicious: 2, harmless: 45, undetected: 20, timeout: 0 },
          message: '12 malicious vendors.',
        }),
        checkUrlHaus: async () => ({
          status: 'matched',
          threats: ['malware_download'],
          message: 'URLhaus listed active malware.',
        }),
        checkPhishTank: async () => ({
          status: 'matched',
          threats: ['PHISHING'],
          message: 'Verified phishing submission.',
        }),
        analyzeText: async () => ({
          data: {
            classification: 'likely_scam',
            confidence: 95,
            threatType: 'Brand Impersonation Phishing',
            summary: 'Lookalike Microsoft URL flagged across multiple feeds.',
            explanation: 'Combines character substitution, HTTP transport, and confirmed phishing matches.',
            detectedTactics: [
              {
                category: 'credential_harvesting',
                label: 'OAuth Credential Trap',
                severity: 'high',
                detail: 'Path mimics OAuth2 sign-in.',
              },
            ],
            evidenceQuotes: ['login-micros0ft-support.top'],
            recommendations: ['Do not open link.'],
          },
          provider: { status: 'completed', model: 'gemini-3.5-flash-lite', message: 'OK' },
        }),
      }
    );

    expect(unifiedReportSchema.safeParse(report).success).toBe(true);
    expect(report.verificationStatus).toBe('VERIFIED_THREAT');
    // 40 (confirmed malicious URL, NOT 40x4!) + 20 (credential harvesting) + 10 (impersonation) + 7 (http + .top) = 77 CRITICAL
    expect(report.riskScore).toBe(77);
    expect(report.riskLevel).toBe('CRITICAL');
    expect(report.categories).toContain('Phishing');
    expect(report.categories).toContain('Malware distribution');
    expect(report.categories).toContain('Brand impersonation');
    expect(report.confidence.level).toBe('HIGH');
  });

  it('scores suspicious messages without malicious URLs and OTP theft attempts accurately', async () => {
    const report = await analyzeMessage(
      {
        message:
          'URGENT from Bank Security Team: Your debit card is suspended. Reply immediately with your OTP and PIN code to prevent permanent account lock.',
      },
      {
        analyzeText: async () => ({
          data: {
            classification: 'likely_scam',
            confidence: 95,
            threatType: 'OTP & PIN Harvesting',
            summary: 'Coercive bank impersonation demanding OTP and PIN via reply.',
            explanation: 'Legitimate banks never request OTPs or PINs via message replies.',
            detectedTactics: [
              {
                category: 'otp_theft',
                label: 'OTP Solicitation',
                severity: 'high',
                detail: 'Asks user to reply with OTP.',
              },
              {
                category: 'urgency',
                label: 'Account Lock Threat',
                severity: 'medium',
                detail: 'Urgent suspension pressure.',
              },
            ],
            evidenceQuotes: ['Reply immediately with your OTP and PIN'],
            recommendations: ['Never share OTPs.'],
          },
          provider: { status: 'completed', model: 'gemini-3.5-flash-lite', message: 'OK' },
        }),
      }
    );

    // No URLs -> Safe Browsing not applicable
    expect(report.sourceStatuses.safeBrowsing.status).toBe('not_applicable');
    // 20 (OTP) + 8 (single medium urgency) + 8 (single medium impersonation) = 36 MODERATE
    expect(report.riskScore).toBe(36);
    expect(report.riskLevel).toBe('MODERATE');
    expect(report.categories).toContain('OTP theft');
    expect(report.categories).toContain('Phishing');
    expect(report.recommendations.some((r) => r.includes('OTP'))).toBe(true);
    expect(report.indicatorExplanations.length).toBeGreaterThan(0);
  });

  it('detects fake job offers and includes India 1930 & cybercrime.gov.in guidance for financial fraud', async () => {
    const report = await analyzeMessage(
      {
        message:
          'Congratulations! Remote data entry clerk job paying $450/day with no experience required. Message our HR manager on Telegram and pay a $95 refundable deposit fee immediately.',
        language: 'en',
      },
      {
        analyzeText: async () => ({
          data: null,
          provider: {
            status: 'unavailable',
            model: 'gemini-3.5-flash-lite',
            message: 'GEMINI_API_KEY missing.',
          },
        }),
      }
    );

    expect(report.categories).toContain('Fake job offers');
    expect(report.categories).toContain('Advance-fee fraud');
    expect(report.categories).toContain('Financial fraud');
    expect(report.recommendations.some((r) => r.includes('1930') && r.includes('cybercrime.gov.in'))).toBe(
      true
    );

    // Also verify Hindi recommendations include 1930 and cybercrime.gov.in while keeping categories identical
    const hiReport = await analyzeMessage(
      {
        message:
          'Congratulations! Remote data entry clerk job paying $450/day with no experience required. Message our HR manager on Telegram and pay a $95 refundable deposit fee immediately.',
        language: 'hi',
      },
      {
        analyzeText: async () => ({
          data: null,
          provider: {
            status: 'unavailable',
            model: 'gemini-3.5-flash-lite',
            message: 'GEMINI_API_KEY missing.',
          },
        }),
      }
    );
    expect(hiReport.riskScore).toBe(report.riskScore);
    expect(hiReport.riskLevel).toBe(report.riskLevel);
    expect(hiReport.verificationStatus).toBe(report.verificationStatus);
    expect(hiReport.categories).toEqual(report.categories);
    expect(hiReport.indicators.map((i) => i.indicator)).toEqual(
      report.indicators.map((i) => i.indicator)
    );
    expect(hiReport.recommendations.some((r) => r.includes('1930') && r.includes('cybercrime.gov.in'))).toBe(
      true
    );
    expect(hiReport.explanation).toMatch(/[\u0900-\u097F]/);

    // Also verify Hinglish preserves score, level, categories, verificationStatus, and machine-readable indicators
    const hinglishReport = await analyzeMessage(
      {
        message:
          'Congratulations! Remote data entry clerk job paying $450/day with no experience required. Message our HR manager on Telegram and pay a $95 refundable deposit fee immediately.',
        language: 'hinglish',
      },
      {
        analyzeText: async () => ({
          data: null,
          provider: {
            status: 'unavailable',
            model: 'gemini-3.5-flash-lite',
            message: 'GEMINI_API_KEY missing.',
          },
        }),
      }
    );
    expect(hinglishReport.language).toBe('hinglish');
    expect(hinglishReport.riskScore).toBe(report.riskScore);
    expect(hinglishReport.riskLevel).toBe(report.riskLevel);
    expect(hinglishReport.verificationStatus).toBe(report.verificationStatus);
    expect(hinglishReport.categories).toEqual(report.categories);
    expect(hinglishReport.indicators.map((i) => i.indicator)).toEqual(
      report.indicators.map((i) => i.indicator)
    );
    expect(hinglishReport.evidence).toEqual(report.evidence);
    expect(
      hinglishReport.recommendations.some(
        (r) => r.includes('1930') && r.includes('cybercrime.gov.in')
      )
    ).toBe(true);
    expect(hinglishReport.explanation.toLowerCase()).toContain('scan');
  });

  it('scores legitimate messages as LOW (0) while keeping confidence independent from riskScore', async () => {
    const report = await analyzeMessage(
      {
        message: 'Hi Priya, please share the Q3 engineering design doc before Friday afternoon.',
      },
      {
        analyzeText: async () => ({
          data: {
            classification: 'legitimate',
            confidence: 97,
            threatType: 'Legitimate Communication',
            summary: 'Normal workplace collaboration message.',
            explanation: 'No scam tactics, links, OTP requests, or coercive language found.',
            detectedTactics: [],
            evidenceQuotes: ['share the Q3 engineering design doc'],
            recommendations: ['No threat indicators found.'],
          },
          provider: { status: 'completed', model: 'gemini-3.5-flash-lite', message: 'OK' },
        }),
      }
    );

    expect(report.riskScore).toBe(0);
    expect(report.riskLevel).toBe('LOW');
    expect(report.categories).toEqual([]);
    expect(report.verificationStatus).toBe('NO_KNOWN_THREAT_FOUND');
    // Confidence is HIGH because independent sources agreed and evidence was clean — NOT tied to low riskScore!
    expect(report.confidence.level).toBe('HIGH');
    expect(report.confidence.factors.agreement).toBe('AGREE');
  });

  it('handles conflicting threat-intelligence sources honestly without cancelling confirmed threats', async () => {
    const report = await analyzeUrl(
      { url: 'https://disputed-portal.example/home', enableVirusTotal: true },
      {
        checkSafeBrowsing: async () => ({
          status: 'matched',
          threats: ['SOCIAL_ENGINEERING'],
          message: 'Safe Browsing flagged SOCIAL_ENGINEERING.',
        }),
        checkVirusTotal: async () => ({
          status: 'completed',
          stats: { malicious: 0, suspicious: 0, harmless: 68, undetected: 12, timeout: 0 },
          message: '0 malicious, 68 harmless.',
        }),
        checkUrlHaus: async () => ({
          status: 'no_match',
          threats: [],
          message: 'Not in URLhaus.',
        }),
        checkPhishTank: async () => ({
          status: 'no_match',
          threats: [],
          message: 'Not in PhishTank.',
        }),
        analyzeText: async () => ({
          data: {
            classification: 'legitimate',
            confidence: 70,
            threatType: 'Uncertain URL',
            summary: 'Text appears benign.',
            explanation: 'URL string lacks phishing keywords.',
            detectedTactics: [],
            evidenceQuotes: [],
            recommendations: ['Be cautious.'],
          },
          provider: { status: 'completed', model: 'gemini-3.5-flash-lite', message: 'OK' },
        }),
      }
    );

    expect(report.verificationStatus).toBe('VERIFIED_THREAT');
    expect(report.riskScore).toBe(40);
    expect(report.confidence.factors.agreement).toBe('CONFLICTING');
    expect(report.confidence.level).toBe('MODERATE');
    expect(report.explanation.toLowerCase()).toContain('conflicting');
  });

  it('prevents duplicate evidence from double-counting and produces identical scores for identical evidence regardless of ordering', () => {
    const findingA: EvidenceFinding = {
      id: 'b-otp-det',
      source: 'deterministic',
      category: 'otp_theft',
      signalBucket: 'otp_or_credential_theft',
      indicator: 'OTP Solicitation',
      description: 'Requests OTP.',
      severity: 'high',
      verificationStatus: 'SUSPICIOUS_INDICATOR',
      supportingEvidence: ['share OTP'],
      whereAppeared: 'Message',
    };
    const findingB: EvidenceFinding = {
      id: 'a-otp-gem',
      source: 'gemini',
      category: 'otp_theft',
      signalBucket: 'otp_or_credential_theft',
      indicator: 'Gemini OTP Theft',
      description: 'Detects OTP prompt.',
      severity: 'high',
      verificationStatus: 'SUSPICIOUS_INDICATOR',
      supportingEvidence: ['share OTP'],
      whereAppeared: 'Message',
    };
    const findingC: EvidenceFinding = {
      id: 'c-urgency',
      source: 'deterministic',
      category: 'urgency',
      signalBucket: 'urgency_and_manipulation',
      indicator: 'Urgency',
      description: 'Urgent deadline.',
      severity: 'medium',
      verificationStatus: 'SUSPICIOUS_INDICATOR',
      supportingEvidence: ['within 2 hours'],
      whereAppeared: 'Message',
    };

    const scoreForward = calculateRiskScore([findingA, findingB, findingC]);
    const scoreReversed = calculateRiskScore([findingC, findingB, findingA]);

    expect(scoreForward.riskScore).toBe(scoreReversed.riskScore);
    expect(scoreForward.scoreBreakdown).toEqual(scoreReversed.scoreBreakdown);
    // Two overlapping OTP findings must cap at maxWeight 20 (NOT 40!)
    expect(scoreForward.riskScore).toBe(28); // 20 + 8 (single medium urgency)

    // Correlated evidence aggregation merges duplicate source+category findings cleanly
    const agg1 = aggregateEvidence({
      mode: 'message',
      deterministicFindings: [
        {
          id: 'det-otp',
          category: 'otp_theft',
          label: 'OTP Request',
          severity: 'high',
          status: 'detected',
          detail: 'Asks for OTP.',
          supportingEvidence: ['share OTP'],
          whereAppeared: 'Message',
        },
      ],
      deterministicEvidence: [],
      geminiData: {
        classification: 'likely_scam',
        confidence: 90,
        threatType: 'OTP Theft',
        summary: 'OTP scam.',
        explanation: 'Requests OTP.',
        detectedTactics: [
          {
            category: 'otp_theft',
            label: 'OTP Request',
            severity: 'high',
            detail: 'Asks for OTP.',
          },
        ],
        evidenceQuotes: ['share OTP'],
        recommendations: ['Never share OTP.'],
      },
      geminiProvider: { status: 'completed', model: 'gemini-3.5-flash-lite', message: 'OK' },
      safeBrowsing: { status: 'not_applicable', threats: [], message: 'N/A' },
      virusTotal: { status: 'not_applicable', message: 'N/A' },
      urlHaus: { status: 'not_applicable', threats: [], message: 'N/A' },
      phishTank: { status: 'not_applicable', threats: [], message: 'N/A' },
    });

    const otpFindings = agg1.findings.filter((f) => f.category === 'otp_theft');
    expect(otpFindings).toHaveLength(1);
    expect(otpFindings[0].corroboratedBy).toEqual(['deterministic', 'gemini']);
  });

  it('enforces risk score boundaries (0-24 LOW, 25-49 MODERATE, 50-74 HIGH, 75-100 CRITICAL), never exceeds 100, and handles missing evidence', () => {
    expect(classifyRiskLevel(0)).toBe('LOW');
    expect(classifyRiskLevel(24)).toBe('LOW');
    expect(classifyRiskLevel(25)).toBe('MODERATE');
    expect(classifyRiskLevel(49)).toBe('MODERATE');
    expect(classifyRiskLevel(50)).toBe('HIGH');
    expect(classifyRiskLevel(74)).toBe('HIGH');
    expect(classifyRiskLevel(75)).toBe('CRITICAL');
    expect(classifyRiskLevel(100)).toBe('CRITICAL');

    // Missing evidence -> 0 LOW
    const emptyScore = calculateRiskScore([]);
    expect(emptyScore.riskScore).toBe(0);
    expect(emptyScore.riskLevel).toBe('LOW');
    expect(classifyThreatCategories({ findings: [], riskLevel: 'LOW' })).toEqual([]);

    // Custom oversized weights -> total still strictly clamped <= 100
    const maxFindings: EvidenceFinding[] = [
      {
        id: '1',
        source: 'safe_browsing',
        category: 'reputation',
        signalBucket: 'confirmed_malicious_url',
        indicator: 'SB',
        description: 'Match',
        severity: 'critical',
        verificationStatus: 'CONFIRMED_THREAT',
        supportingEvidence: ['url'],
        whereAppeared: 'URL',
      },
      {
        id: '2',
        source: 'deterministic',
        category: 'otp_theft',
        signalBucket: 'otp_or_credential_theft',
        indicator: 'OTP',
        description: 'OTP',
        severity: 'high',
        verificationStatus: 'SUSPICIOUS_INDICATOR',
        supportingEvidence: ['otp'],
        whereAppeared: 'Message',
      },
    ];
    const capped = calculateRiskScore(maxFindings, {
      weights: { confirmedMaliciousUrl: 80, otpOrCredentialTheft: 60 },
    });
    expect(capped.riskScore).toBe(100);
    expect(capped.riskLevel).toBe('CRITICAL');
  });

  it('assesses confidence independently when APIs are unavailable', () => {
    const aggregated = aggregateEvidence({
      mode: 'url',
      deterministicFindings: [],
      deterministicEvidence: [],
      geminiData: null,
      geminiProvider: {
        status: 'unavailable',
        model: 'gemini-3.5-flash-lite',
        message: 'Gemini unavailable',
      },
      safeBrowsing: { status: 'unavailable', threats: [], message: 'SB unavailable' },
      virusTotal: { status: 'unavailable', message: 'VT unavailable' },
      urlHaus: { status: 'not_configured', threats: [], message: 'URLhaus unconfigured' },
      phishTank: { status: 'unavailable', threats: [], message: 'PT unavailable' },
      reputationTargetUrl: 'https://example.org',
    });

    const conf = assessConfidence({ aggregated, findings: aggregated.findings, language: 'en' });
    expect(conf.level).toBe('LOW');
    expect(conf.factors.agreement).toBe('INSUFFICIENT_SOURCES');
  });

  it('tests URLhaus and PhishTank services with mocked responses and missing-key handling', async () => {
    const uhMissing = await createUrlHausService({ apiKey: '' }).checkUrl({
      normalizedUrl: 'https://example.com',
      isPublicRoutable: true,
    });
    expect(uhMissing.status).toBe('not_configured');

    const uhMatch = await createUrlHausService({
      apiKey: 'uh-key',
      fetchFn: vi.fn(async () =>
        new Response(
          JSON.stringify({
            query_status: 'ok',
            url_status: 'online',
            threat: 'malware_download',
            tags: ['exe', 'trojan'],
          }),
          { status: 200 }
        )
      ) as unknown as typeof fetch,
    }).checkUrl({ normalizedUrl: 'https://bad.example/payload.exe', isPublicRoutable: true });
    expect(uhMatch.status).toBe('matched');
    expect(uhMatch.threats).toContain('malware_download');

    const ptMatch = await createPhishTankService({
      fetchFn: vi.fn(async () =>
        new Response(
          JSON.stringify({
            results: { in_database: true, valid: true, verified: true },
          }),
          { status: 200 }
        )
      ) as unknown as typeof fetch,
    }).checkUrl({ normalizedUrl: 'https://phish.example/login', isPublicRoutable: true });
    expect(ptMatch.status).toBe('matched');
    expect(ptMatch.threats).toContain('PHISHING');
  });

  it('orchestrates combined multi-module scans without calling irrelevant APIs', async () => {
    const checkSb = vi.fn(async () => ({
      status: 'matched' as const,
      threats: ['SOCIAL_ENGINEERING'],
      message: 'Matched',
    }));

    // Combined message + URL invokes Safe Browsing
    const withUrl = await analyzeCombined(
      {
        message: 'Urgent verify OTP now!',
        url: 'https://testsafebrowsing.appspot.com/s/phishing.html',
        enableVirusTotal: false,
      },
      {
        checkSafeBrowsing: checkSb,
        checkUrlHaus: async () => ({ status: 'not_configured', threats: [], message: 'N/A' }),
        checkPhishTank: async () => ({ status: 'no_match', threats: [], message: 'No match' }),
        analyzeText: async () => ({
          data: null,
          provider: { status: 'unavailable', model: 'gemini-3.5-flash-lite', message: 'Missing' },
        }),
      }
    );
    expect(checkSb).toHaveBeenCalledTimes(1);
    expect(withUrl.riskScore).toBeGreaterThanOrEqual(60);
    expect(withUrl.categories).toContain('OTP theft');
    expect(withUrl.categories).toContain('Phishing');
  });

  it('retains India 1930 and cybercrime.gov.in guidance when Phishing, OTP, Credential harvesting, and Financial fraud co-occur', () => {
    const categories = [
      'Phishing',
      'Financial fraud',
      'OTP theft',
      'Credential harvesting',
      'Social engineering',
    ] as const;

    const enRecs = generateRecommendations({
      categories: [...categories],
      riskLevel: 'HIGH',
      verificationStatus: 'SUSPICIOUS_INDICATORS_ONLY',
      geminiData: null,
      language: 'en',
    });
    expect(enRecs.some((r) => r.includes('1930') && r.includes('cybercrime.gov.in'))).toBe(true);

    const hiRecs = generateRecommendations({
      categories: [...categories],
      riskLevel: 'HIGH',
      verificationStatus: 'SUSPICIOUS_INDICATORS_ONLY',
      geminiData: null,
      language: 'hi',
    });
    expect(hiRecs.some((r) => r.includes('1930') && r.includes('cybercrime.gov.in'))).toBe(true);
  });
});
