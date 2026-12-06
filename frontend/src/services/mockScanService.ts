import type {
  DashboardSummary,
  RiskCategory,
  ScanResult,
  WeeklyTrendPoint,
} from '@/types/scan.types';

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
