import { ApiClientError, apiRequest } from '@/services/apiClient';
import type {
  AnyScanInput,
  DashboardSummary,
  RiskCategory,
  ScanResult,
  WeeklyTrendPoint,
} from '@/types/scan.types';
import { truncateText } from '@/utils/formatters';
import { getRiskCategoryFromScore } from '@/utils/riskStyles';

export const DEMO_SCAN_RESULTS: ScanResult[] = [
  {
    id: 'SCN-2026-0842',
    mode: 'message',
    targetPreview:
      'URGENT: Your Chase debit card is suspended. Confirm PIN & SSN within 2 hours at http://chase-verify-auth.top/unlock',
    submittedAt: '2026-12-06T06:05:00Z',
    status: 'Flagged',
    riskScore: 94,
    riskCategory: 'Critical',
    threatType: 'Banking Credential Smishing',
    confidence: 96,
    isDemo: true,
    indicators: [
      {
        id: 'ind-1',
        label: 'Artificial Urgency & Coercion',
        severity: 'critical',
        status: 'Detected',
        summary: 'Threatens immediate 2-hour account suspension to suppress critical verification.',
      },
      {
        id: 'ind-2',
        label: 'Unregistered Lookalike Domain (.top)',
        severity: 'critical',
        status: 'Detected',
        summary: 'Domain "chase-verify-auth.top" does not match official bank infrastructure.',
      },
      {
        id: 'ind-3',
        label: 'Sensitive PII / PIN Harvesting Request',
        severity: 'high',
        status: 'Detected',
        summary: 'Explicitly requests card PIN and Social Security digits via web form.',
      },
      {
        id: 'ind-4',
        label: 'Unencrypted Transport (HTTP)',
        severity: 'medium',
        status: 'Detected',
        summary: 'Link lacks TLS encryption, inconsistent with financial institutions.',
      },
    ],
    evidence: [
      { id: 'ev-1', label: 'Extracted URL', value: 'http://chase-verify-auth.top/unlock', highlight: true },
      { id: 'ev-2', label: 'Urgency Phrase', value: 'Confirm PIN & SSN within 2 hours', highlight: true },
      { id: 'ev-3', label: 'Claimed Brand', value: 'Chase Bank (Impersonated)' },
      { id: 'ev-4', label: 'Channel', value: 'Inbound SMS (+1-833-xxx-4419)' },
    ],
    explanation:
      'Demonstration Analysis: This SMS exhibits classic credential-harvesting smishing behavior. Legitimate banks never request full SSNs or card PINs over unverified .top links or impose 2-hour threat deadlines.',
    recommendations: [
      'Do not tap or open the embedded URL.',
      'Block and report the sender number as spam to your carrier.',
      'Verify account status only by calling the number printed on the back of your physical card.',
      'If you already entered credentials, immediately freeze your card and update your banking password.',
    ],
  },
  {
    id: 'SCN-2026-0841',
    mode: 'url',
    targetPreview: 'https://login-micros0ft-support.com/oauth2/authorize?client=verify',
    submittedAt: '2026-12-06T05:18:00Z',
    status: 'Flagged',
    riskScore: 87,
    riskCategory: 'Critical',
    threatType: 'Homoglyph Credential Phishing',
    confidence: 93,
    isDemo: true,
    indicators: [
      {
        id: 'ind-1',
        label: 'Brand Character Substitution (Typosquat)',
        severity: 'critical',
        status: 'Detected',
        summary: 'Uses zero ("0") in place of "o" inside "micros0ft" to mimic Microsoft.',
      },
      {
        id: 'ind-2',
        label: 'Suspicious OAuth Redirect Query',
        severity: 'high',
        status: 'Detected',
        summary: 'Mimics standard OAuth2 authorization paths to capture enterprise tokens.',
      },
      {
        id: 'ind-3',
        label: 'Domain Age Anomaly (Demo Signal)',
        severity: 'high',
        status: 'Detected',
        summary: 'Simulated WHOIS signal indicates newly registered domain (< 14 days).',
      },
    ],
    evidence: [
      { id: 'ev-1', label: 'Homoglyph Token', value: 'micros0ft (0 substituted for o)', highlight: true },
      { id: 'ev-2', label: 'Host Domain', value: 'login-micros0ft-support.com', highlight: true },
      { id: 'ev-3', label: 'Path Pattern', value: '/oauth2/authorize?client=verify' },
    ],
    explanation:
      'Demonstration Analysis: The URL leverages visual character substitution ("micros0ft") combined with an OAuth-style path designed to deceive corporate users into granting token access or entering SSO credentials.',
    recommendations: [
      'Do not enter organizational or personal Microsoft credentials on this page.',
      'Bookmark official sign-in portals (login.microsoftonline.com) instead of following email links.',
      'Notify your IT security desk if this link arrived in a workplace inbox.',
    ],
  },
  {
    id: 'SCN-2026-0840',
    mode: 'email',
    targetPreview: 'billing@vendor-invoicing-desk.com — "RE: Overdue Wire Transfer #INV-9921"',
    submittedAt: '2026-12-06T03:42:00Z',
    status: 'Flagged',
    riskScore: 71,
    riskCategory: 'High Risk',
    threatType: 'Business Email Compromise (BEC)',
    confidence: 88,
    isDemo: true,
    indicators: [
      {
        id: 'ind-1',
        label: 'Lookalike Vendor Domain',
        severity: 'high',
        status: 'Detected',
        summary: 'External generic domain mimics internal or established partner billing teams.',
      },
      {
        id: 'ind-2',
        label: 'Wire / Bank Detail Change Trigger',
        severity: 'high',
        status: 'Detected',
        summary: 'Requests urgent settlement to a newly updated beneficiary routing number.',
      },
      {
        id: 'ind-3',
        label: 'Thread Hijack Prefix ("RE:")',
        severity: 'medium',
        status: 'Detected',
        summary: 'Uses synthetic "RE:" subject prefix without matching prior conversation headers.',
      },
    ],
    evidence: [
      { id: 'ev-1', label: 'Sender Address', value: 'billing@vendor-invoicing-desk.com', highlight: true },
      { id: 'ev-2', label: 'Subject Line', value: 'RE: Overdue Wire Transfer #INV-9921' },
      { id: 'ev-3', label: 'Financial Request', value: 'Immediate ACH / Wire reroute requested', highlight: true },
    ],
    explanation:
      'Demonstration Analysis: Payment diversion emails often pair spoofed reply prefixes with an unfamiliar vendor domain to rush finance staff into wiring funds to attacker-controlled accounts.',
    recommendations: [
      'Confirm any bank detail change via a trusted phone number already on file — never the number in the email.',
      'Hold payment processing until dual-authorization approval is completed.',
      'Inspect full SPF/DKIM authentication headers when Phase 2 header verification is enabled.',
    ],
  },
  {
    id: 'SCN-2026-0839',
    mode: 'screenshot',
    targetPreview: 'crypto-airdrop-claim-banner.png (248 KB)',
    submittedAt: '2026-12-05T21:15:00Z',
    status: 'Flagged',
    riskScore: 76,
    riskCategory: 'High Risk',
    threatType: 'Wallet Drainer / Giveaway Fraud',
    confidence: 85,
    isDemo: true,
    indicators: [
      {
        id: 'ind-1',
        label: 'Guaranteed Return / Bonus Claim',
        severity: 'high',
        status: 'Detected',
        summary: 'Visual banner promises instant 2x token matching upon wallet signature.',
      },
      {
        id: 'ind-2',
        label: 'QR / External Shortlink Overlay',
        severity: 'medium',
        status: 'Detected',
        summary: 'Screenshot directs users to scan an unverified QR code outside official docs.',
      },
    ],
    evidence: [
      { id: 'ev-1', label: 'Artifact Name', value: 'crypto-airdrop-claim-banner.png' },
      { id: 'ev-2', label: 'Visual Callout', value: 'Connect Wallet to Claim 4,500 USDT Bonus', highlight: true },
      { id: 'ev-3', label: 'Detected Pattern', value: 'Unsolicited Web3 approval lure' },
    ],
    explanation:
      'Demonstration Analysis: Unsolicited giveaway screenshots promising instant token drops commonly lead to malicious smart-contract approval prompts that drain connected wallets.',
    recommendations: [
      'Never sign blind wallet transactions or SetApprovalForAll permissions from promotional banners.',
      'Verify announcements exclusively via the project’s verified official website.',
    ],
  },
  {
    id: 'SCN-2026-0838',
    mode: 'url',
    targetPreview: 'https://track-parcel-express.info/reschedule?zip=94105',
    submittedAt: '2026-12-05T16:40:00Z',
    status: 'Completed',
    riskScore: 48,
    riskCategory: 'Warning',
    threatType: 'Suspicious Delivery Redirect',
    confidence: 79,
    isDemo: true,
    indicators: [
      {
        id: 'ind-1',
        label: 'Non-Official Carrier TLD (.info)',
        severity: 'medium',
        status: 'Detected',
        summary: 'Major courier services operate on verified primary brand domains, not generic .info hosts.',
      },
      {
        id: 'ind-2',
        label: 'ZIP Parameter Pre-fill',
        severity: 'medium',
        status: 'Review',
        summary: 'Query parameter personalizes landing page to increase perceived legitimacy.',
      },
    ],
    evidence: [
      { id: 'ev-1', label: 'Suspicious Domain', value: 'track-parcel-express.info', highlight: true },
      { id: 'ev-2', label: 'Query String', value: '?zip=94105' },
    ],
    explanation:
      'Demonstration Analysis: While no explicit credential form was captured in this preview, generic delivery-themed .info domains frequently front small-fee credit card skimming pages.',
    recommendations: [
      'Check delivery tracking directly inside your courier app or merchant order history.',
      'Avoid entering payment card numbers for "redelivery fees" on unfamiliar domains.',
    ],
  },
  {
    id: 'SCN-2026-0837',
    mode: 'message',
    targetPreview:
      'Hi team, reminding everyone that Q4 security awareness training closes Friday at 5 PM in the HR portal.',
    submittedAt: '2026-12-05T11:20:00Z',
    status: 'Verified Safe',
    riskScore: 8,
    riskCategory: 'Safe',
    threatType: 'Legitimate Internal Reminder',
    confidence: 95,
    isDemo: true,
    indicators: [
      {
        id: 'ind-1',
        label: 'External Link Check',
        severity: 'low',
        status: 'Passed',
        summary: 'No suspicious external links, IP literals, or URL shorteners detected.',
      },
      {
        id: 'ind-2',
        label: 'Credential / Payment Solicitation',
        severity: 'low',
        status: 'Passed',
        summary: 'Does not request passwords, OTP codes, gift cards, or wire transfers.',
      },
    ],
    evidence: [
      { id: 'ev-1', label: 'Message Tone', value: 'Standard administrative reminder' },
      { id: 'ev-2', label: 'Action Requested', value: 'Navigate to known internal HR portal' },
    ],
    explanation:
      'Demonstration Analysis: The message contains no coercive language, off-platform redirects, or requests for sensitive credentials.',
    recommendations: [
      'Access the HR portal via your usual trusted corporate bookmark as standard hygiene.',
    ],
  },
  {
    id: 'SCN-2026-0836',
    mode: 'email',
    targetPreview: 'no-reply@github.com — "[GitHub] A new SSH public key was added to your account"',
    submittedAt: '2026-12-04T19:08:00Z',
    status: 'Verified Safe',
    riskScore: 12,
    riskCategory: 'Safe',
    threatType: 'Standard Account Security Alert',
    confidence: 94,
    isDemo: true,
    indicators: [
      {
        id: 'ind-1',
        label: 'Official Sender Domain Match',
        severity: 'low',
        status: 'Passed',
        summary: 'Sender matches official github.com notification domain.',
      },
      {
        id: 'ind-2',
        label: 'No Direct Password Entry Trap',
        severity: 'low',
        status: 'Passed',
        summary: 'Advisory message directs users to review settings manually if unexpected.',
      },
    ],
    evidence: [
      { id: 'ev-1', label: 'Sender Address', value: 'no-reply@github.com' },
      { id: 'ev-2', label: 'Subject', value: '[GitHub] A new SSH public key was added to your account' },
    ],
    explanation:
      'Demonstration Analysis: Alert follows expected security notification structure with an exact official domain and zero credential-harvesting language.',
    recommendations: [
      'Confirm you recently added an SSH key; if you did not, sign in directly at github.com to audit keys.',
    ],
  },
  {
    id: 'SCN-2026-0835',
    mode: 'screenshot',
    targetPreview: 'macbook-system-warning-popup.webp (412 KB)',
    submittedAt: '2026-12-04T14:52:00Z',
    status: 'Flagged',
    riskScore: 89,
    riskCategory: 'Critical',
    threatType: 'Tech Support Scareware Popup',
    confidence: 91,
    isDemo: true,
    indicators: [
      {
        id: 'ind-1',
        label: 'Fake Virus / Kernel Lockout Alert',
        severity: 'critical',
        status: 'Detected',
        summary: 'Browser overlay mimics OS alert claiming critical Trojan infection.',
      },
      {
        id: 'ind-2',
        label: 'Toll-Free Support Call Lure',
        severity: 'high',
        status: 'Detected',
        summary: 'Instructs victim to call an unverified phone number to unlock device.',
      },
    ],
    evidence: [
      { id: 'ev-1', label: 'Artifact Name', value: 'macbook-system-warning-popup.webp' },
      { id: 'ev-2', label: 'Scareware Text', value: 'Call Apple Security Support Immediately: +1-888-xxx-0192', highlight: true },
    ],
    explanation:
      'Demonstration Analysis: Operating systems never lock your browser with full-screen alarms displaying toll-free phone numbers. These popups connect callers to remote-access scam call centers.',
    recommendations: [
      'Force-close the browser tab or window — never call phone numbers shown inside browser popups.',
      'Never install remote desktop tools requested by unsolicited support agents.',
    ],
  },
];

const DEMO_WEEKLY_TREND: WeeklyTrendPoint[] = [
  { day: 'Mon', scans: 18, threats: 6 },
  { day: 'Tue', scans: 24, threats: 9 },
  { day: 'Wed', scans: 21, threats: 7 },
  { day: 'Thu', scans: 32, threats: 14 },
  { day: 'Fri', scans: 29, threats: 11 },
  { day: 'Sat', scans: 15, threats: 5 },
  { day: 'Sun', scans: 22, threats: 8 },
];

export function computeDashboardSummary(scans: ScanResult[]): DashboardSummary {
  const baselineHistoricalScans = 153;
  const baselineThreats = 55;
  const baselineHighRisk = 32;

  const sessionThreats = scans.filter((s) => s.riskScore >= 30).length;
  const sessionHighRisk = scans.filter((s) => s.riskScore >= 60).length;

  const extraScans = Math.max(0, scans.length - DEMO_SCAN_RESULTS.length);
  const extraThreats = Math.max(
    0,
    sessionThreats - DEMO_SCAN_RESULTS.filter((s) => s.riskScore >= 30).length
  );
  const extraHighRisk = Math.max(
    0,
    sessionHighRisk - DEMO_SCAN_RESULTS.filter((s) => s.riskScore >= 60).length
  );

  const counts: Record<RiskCategory, number> = {
    Safe: 94,
    Warning: 27,
    'High Risk': 21,
    Critical: 19,
  };

  for (const scan of scans.slice(0, extraScans)) {
    counts[scan.riskCategory] += 1;
  }

  const averageConfidence = Math.round(
    scans.reduce((acc, s) => acc + s.confidence, 0) / Math.max(1, scans.length)
  );

  return {
    totalScans: baselineHistoricalScans + DEMO_SCAN_RESULTS.length + extraScans,
    threatsDetected: baselineThreats + extraThreats,
    highRiskScans: baselineHighRisk + extraHighRisk,
    averageConfidence,
    riskDistribution: [
      { category: 'Safe', count: counts.Safe, color: '#10B981' },
      { category: 'Warning', count: counts.Warning, color: '#F97316' },
      { category: 'High Risk', count: counts['High Risk'], color: '#EF4444' },
      { category: 'Critical', count: counts.Critical, color: '#DC2626' },
    ],
    weeklyTrend: DEMO_WEEKLY_TREND,
  };
}

const SUSPICIOUS_KEYWORDS = [
  'urgent',
  'suspended',
  'verify',
  'password',
  'pin',
  'ssn',
  'otp',
  'wire',
  'bitcoin',
  'crypto',
  'claim',
  'gift card',
  'locked',
  'click here',
  'immediately',
  'invoice',
  'bank',
  'login',
  '.top',
  '.xyz',
  '.info',
  'bit.ly',
  'tinyurl',
];

function countPatternMatches(text: string): string[] {
  const lower = text.toLowerCase();
  return SUSPICIOUS_KEYWORDS.filter((kw) => lower.includes(kw));
}

function generateScanId(): string {
  const randomSuffix = Math.floor(1000 + Math.random() * 9000);
  return `SCN-2026-${randomSuffix}`;
}

async function validateWithBackendApi(input: AnyScanInput): Promise<{ backendVerified: boolean }> {
  const body =
    input.mode === 'screenshot'
      ? {
          mode: 'screenshot' as const,
          fileName: input.fileName,
          mimeType: input.mimeType,
          fileSizeBytes: input.fileSizeBytes,
          context: input.context || undefined,
        }
      : input;

  try {
    await apiRequest('/api/scans/validate', {
      method: 'POST',
      body: JSON.stringify(body),
      timeoutMs: 4000,
    });
    return { backendVerified: true };
  } catch (error) {
    if (error instanceof ApiClientError && error.status >= 400 && error.status < 500) {
      throw error;
    }
    // If backend server is offline in a static frontend preview, allow Phase 1 mock scan fallback
    return { backendVerified: false };
  }
}

export async function runDemoScan(input: AnyScanInput): Promise<{
  result: ScanResult;
  backendVerified: boolean;
}> {
  const { backendVerified } = await validateWithBackendApi(input);

  // Brief realistic inspection delay for Phase 1 UX loading state demonstration
  await new Promise((resolve) => window.setTimeout(resolve, 850));

  const id = generateScanId();
  const submittedAt = new Date().toISOString();

  if (input.mode === 'message') {
    const hits = countPatternMatches(input.content);
    const hasLink = /https?:\/\//i.test(input.content);
    const riskScore = Math.min(95, 14 + hits.length * 16 + (hasLink ? 18 : 0));
    const riskCategory = getRiskCategoryFromScore(riskScore);

    return {
      backendVerified,
      result: {
        id,
        mode: 'message',
        targetPreview: truncateText(input.content.trim(), 96),
        submittedAt,
        status: riskScore >= 60 ? 'Flagged' : riskScore >= 30 ? 'Completed' : 'Verified Safe',
        riskScore,
        riskCategory,
        threatType:
          riskScore >= 60
            ? 'SMS / Messaging Phishing (Demo)'
            : riskScore >= 30
              ? 'Unverified Promotional / Social Lure (Demo)'
              : 'Low-Risk Informational Message (Demo)',
        confidence: riskScore >= 60 ? 91 : 84,
        isDemo: true,
        indicators: [
          {
            id: 'm-1',
            label: 'Social Engineering Keyword Density',
            severity: hits.length >= 2 ? 'high' : hits.length === 1 ? 'medium' : 'low',
            status: hits.length > 0 ? 'Detected' : 'Passed',
            summary:
              hits.length > 0
                ? `Matched ${hits.length} heuristic trigger(s): ${hits.slice(0, 4).join(', ')}.`
                : 'No high-urgency or credential solicitation keywords detected.',
          },
          {
            id: 'm-2',
            label: 'Embedded Link Presence',
            severity: hasLink ? 'medium' : 'low',
            status: hasLink ? 'Detected' : 'Passed',
            summary: hasLink
              ? 'Contains clickable URL requiring domain verification before opening.'
              : 'No external URLs embedded inside message text.',
          },
        ],
        evidence: [
          { id: 'ev-1', label: 'Channel', value: input.channel?.trim() || 'Direct Message / SMS' },
          { id: 'ev-2', label: 'Payload Excerpt', value: truncateText(input.content.trim(), 140), highlight: riskScore >= 60 },
          ...(hits.length > 0
            ? [{ id: 'ev-3', label: 'Matched Tokens', value: hits.join(', '), highlight: true }]
            : []),
        ],
        explanation:
          riskScore >= 60
            ? 'Demonstration Verdict: The submitted message combines urgency triggers or credential requests with external redirection patterns typical of smishing scams.'
            : riskScore >= 30
              ? 'Demonstration Verdict: Some cautious indicators were spotted. Verify the sender independently before acting on links or requests.'
              : 'Demonstration Verdict: No overt scam indicators matched our Phase 1 preview heuristics. Always exercise standard caution with unknown senders.',
        recommendations:
          riskScore >= 30
            ? [
                'Avoid clicking links inside unsolicited messages.',
                'Contact the claimed organization using a verified official phone number or app.',
                'Never share one-time verification codes (OTP), PINs, or passwords.',
              ]
            : [
                'Verify sender identity if the message asks you to take any financial action.',
                'Live LLM semantic verification will run here in Phase 2+.',
              ],
      },
    };
  }

  if (input.mode === 'url') {
    const parsed = new URL(input.url.trim());
    const hits = countPatternMatches(input.url);
    const isHttpOnly = parsed.protocol === 'http:';
    const hasSuspiciousTld = /\.(top|xyz|info|click|zip|ru|tk)$/i.test(parsed.hostname);
    const hasBrandLookalike = /(paypa1|micros0ft|arnazon|app1e|secure-login|verify)/i.test(
      parsed.hostname
    );

    const riskScore = Math.min(
      96,
      12 +
        hits.length * 14 +
        (isHttpOnly ? 16 : 0) +
        (hasSuspiciousTld ? 24 : 0) +
        (hasBrandLookalike ? 32 : 0)
    );
    const riskCategory = getRiskCategoryFromScore(riskScore);

    return {
      backendVerified,
      result: {
        id,
        mode: 'url',
        targetPreview: input.url.trim(),
        submittedAt,
        status: riskScore >= 60 ? 'Flagged' : riskScore >= 30 ? 'Completed' : 'Verified Safe',
        riskScore,
        riskCategory,
        threatType:
          riskScore >= 60
            ? 'Suspicious Phishing / Lookalike URL (Demo)'
            : riskScore >= 30
              ? 'Elevated Domain Risk Indicators (Demo)'
              : 'Standard HTTPS Destination (Demo)',
        confidence: 89,
        isDemo: true,
        indicators: [
          {
            id: 'u-1',
            label: 'Transport Protocol Security',
            severity: isHttpOnly ? 'high' : 'low',
            status: isHttpOnly ? 'Detected' : 'Passed',
            summary: isHttpOnly
              ? 'Uses unencrypted HTTP instead of HTTPS.'
              : 'Uses encrypted HTTPS transport.',
          },
          {
            id: 'u-2',
            label: 'Hostname & TLD Reputation Check (Demo)',
            severity: hasBrandLookalike ? 'critical' : hasSuspiciousTld ? 'medium' : 'low',
            status: hasBrandLookalike || hasSuspiciousTld ? 'Detected' : 'Passed',
            summary: hasBrandLookalike
              ? `Hostname "${parsed.hostname}" resembles known brand spoofing patterns.`
              : hasSuspiciousTld
                ? `Hostname uses higher-abuse TLD (${parsed.hostname}).`
                : `Hostname "${parsed.hostname}" shows no obvious typosquatting patterns in Phase 1 mock check.`,
          },
        ],
        evidence: [
          { id: 'ev-1', label: 'Hostname', value: parsed.hostname, highlight: riskScore >= 60 },
          { id: 'ev-2', label: 'Protocol', value: parsed.protocol.replace(':', '').toUpperCase() },
          { id: 'ev-3', label: 'Path & Query', value: `${parsed.pathname}${parsed.search}` || '/' },
          ...(input.context?.trim()
            ? [{ id: 'ev-4', label: 'User Context', value: input.context.trim() }]
            : []),
        ],
        explanation:
          riskScore >= 60
            ? 'Demonstration Verdict: Multiple domain structure anomalies suggest this URL could host a spoofed sign-in or malware redirect page.'
            : riskScore >= 30
              ? 'Demonstration Verdict: The URL exhibits elevated risk properties (such as unencrypted HTTP or non-standard TLD). Confirm domain ownership before proceeding.'
              : 'Demonstration Verdict: No red-flag URL patterns triggered in this Phase 1 preview. Safe Browsing and VirusTotal feeds integrate in upcoming phases.',
        recommendations:
          riskScore >= 30
            ? [
                'Do not enter credentials, payment info, or wallet keys on this domain.',
                'Navigate to the official website manually via search or bookmark.',
              ]
            : [
                'Confirm the exact domain spelling in your browser address bar before signing in.',
              ],
      },
    };
  }

  if (input.mode === 'email') {
    const combined = `${input.sender} ${input.subject} ${input.body}`;
    const hits = countPatternMatches(combined);
    const senderDomain = input.sender.split('@')[1]?.toLowerCase() ?? '';
    const suspiciousDomain = /(desk|support-verify|secure|billing-now|top|xyz)/i.test(senderDomain);
    const riskScore = Math.min(95, 10 + hits.length * 15 + (suspiciousDomain ? 26 : 0));
    const riskCategory = getRiskCategoryFromScore(riskScore);

    return {
      backendVerified,
      result: {
        id,
        mode: 'email',
        targetPreview: `${input.sender.trim()} — "${truncateText(input.subject.trim(), 54)}"`,
        submittedAt,
        status: riskScore >= 60 ? 'Flagged' : riskScore >= 30 ? 'Completed' : 'Verified Safe',
        riskScore,
        riskCategory,
        threatType:
          riskScore >= 60
            ? 'Phishing / Business Email Compromise (Demo)'
            : riskScore >= 30
              ? 'Unverified Sender Request (Demo)'
              : 'Routine Email Structure (Demo)',
        confidence: 87,
        isDemo: true,
        indicators: [
          {
            id: 'e-1',
            label: 'Sender Domain Alignment (Demo)',
            severity: suspiciousDomain ? 'high' : 'low',
            status: suspiciousDomain ? 'Detected' : 'Passed',
            summary: suspiciousDomain
              ? `Sender domain "${senderDomain}" matches common impersonation naming patterns.`
              : `Sender domain "${senderDomain}" passed Phase 1 format screening.`,
          },
          {
            id: 'e-2',
            label: 'Body Urgency & Credential Signals',
            severity: hits.length >= 2 ? 'high' : hits.length === 1 ? 'medium' : 'low',
            status: hits.length > 0 ? 'Detected' : 'Passed',
            summary:
              hits.length > 0
                ? `Detected ${hits.length} suspicious term(s): ${hits.slice(0, 4).join(', ')}.`
                : 'No common phishing pressure phrases identified.',
          },
        ],
        evidence: [
          { id: 'ev-1', label: 'From', value: input.sender.trim(), highlight: suspiciousDomain },
          { id: 'ev-2', label: 'Subject', value: input.subject.trim() },
          { id: 'ev-3', label: 'Body Preview', value: truncateText(input.body.trim(), 140) },
        ],
        explanation:
          riskScore >= 60
            ? 'Demonstration Verdict: Sender domain characteristics combined with urgency or payment/account triggers resemble phishing or invoice fraud campaigns.'
            : riskScore >= 30
              ? 'Demonstration Verdict: Review sender authenticity carefully before downloading attachments or replying with sensitive info.'
              : 'Demonstration Verdict: Email fields look benign under Phase 1 preview screening. Full AI & header inspection will run in Phase 2.',
        recommendations: [
          'Verify unexpected financial or password-reset emails through a separate trusted channel.',
          'Inspect attachment extensions before opening downloaded files.',
        ],
      },
    };
  }

  // Screenshot mode
  const contextHits = countPatternMatches(`${input.fileName} ${input.context ?? ''}`);
  const riskScore = Math.min(92, 42 + contextHits.length * 16);
  const riskCategory = getRiskCategoryFromScore(riskScore);

  return {
    backendVerified,
    result: {
      id,
      mode: 'screenshot',
      targetPreview: `${input.fileName} (${Math.round(input.fileSizeBytes / 1024)} KB)`,
      submittedAt,
      status: riskScore >= 60 ? 'Flagged' : 'Completed',
      riskScore,
      riskCategory,
      threatType:
        riskScore >= 60
          ? 'Visual Phishing / Scareware UI Artifact (Demo)'
          : 'Pending Multimodal OCR Review (Demo)',
      confidence: 82,
      isDemo: true,
      indicators: [
        {
          id: 's-1',
          label: 'Image Metadata & Format Integrity',
          severity: 'low',
          status: 'Passed',
          summary: `Verified ${input.mimeType} screenshot payload ready for multimodal AI inspection.`,
        },
        {
          id: 's-2',
          label: 'Context / Filename Threat Cue',
          severity: riskScore >= 60 ? 'high' : 'medium',
          status: riskScore >= 60 ? 'Detected' : 'Review',
          summary:
            contextHits.length > 0
              ? `Screenshot metadata/context indicates high-risk lure (${contextHits.join(', ')}).`
              : 'Phase 1 preview awaits multimodal Gemini Vision OCR integration in Phase 2.',
        },
      ],
      evidence: [
        { id: 'ev-1', label: 'Uploaded File', value: input.fileName },
        { id: 'ev-2', label: 'MIME Type', value: input.mimeType },
        ...(input.context?.trim()
          ? [{ id: 'ev-3', label: 'Submitted Context', value: input.context.trim(), highlight: true }]
          : []),
      ],
      explanation:
        'Demonstration Verdict: Screenshot validated and staged cleanly. In Phase 1, visual OCR and brand-spoofing detection are simulated; Phase 2 connects multimodal AI vision analysis.',
      recommendations: [
        'Do not call phone numbers or visit shortened links shown inside unexpected popups.',
        'Cross-check claimed account warnings directly in the official app.',
      ],
    },
  };
}
