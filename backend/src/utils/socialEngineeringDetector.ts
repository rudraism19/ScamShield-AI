import type {
  AnalysisEvidence,
  AnalysisIndicator,
  IndicatorCategory,
  IndicatorSeverity,
} from '../types/analysis.types.js';

interface PatternRule {
  id: string;
  category: IndicatorCategory;
  label: string;
  severity: IndicatorSeverity;
  patterns: RegExp[];
  detail: string;
  requiresCorroboration?: boolean;
}

/**
 * Evidence-based pattern rules covering fake offers, job scams, advance-fee fraud,
 * lotteries, scholarships, investment scams, unrealistic discounts, impersonation,
 * OTP theft, credential harvesting, and fear/urgency manipulation.
 *
 * Unusual offers alone (without coercive, payment, or credential-theft corroboration)
 * are NOT automatically elevated to likely scams.
 */
const SIGNAL_RULES: PatternRule[] = [
  {
    id: 'se-otp-theft',
    category: 'otp_theft',
    label: 'One-Time Passcode (OTP) or PIN Request',
    severity: 'high',
    patterns: [
      /\b(share|send|confirm|verify|enter|reply with|provide)\b.{0,35}\b(otp|one[- ]time (code|passcode|password)|2fa|pin|cvv|security code)\b/i,
      /\b(otp|verification code)\b.{0,30}\b(expire|verify|cancel|refund)\b/i,
    ],
    detail: 'Requests one-time verification codes, card PINs, or CVV security digits.',
  },
  {
    id: 'se-credential-harvesting',
    category: 'credential_harvesting',
    label: 'Sensitive Credential / Identity Solicitation',
    severity: 'high',
    patterns: [
      /\b(confirm|update|verify|re-?enter)\b.{0,35}\b(password|ssn|social security|bank login|seed phrase|recovery phrase|private key)\b/i,
      /\b(connect|sync|validate)\b.{0,25}\b(wallet|metamask|ledger)\b/i,
    ],
    detail: 'Prompts for passwords, SSN, seed phrases, or wallet authentication.',
  },
  {
    id: 'se-urgency-fear',
    category: 'urgency',
    label: 'Artificial Urgency & Fear Manipulation',
    severity: 'medium',
    patterns: [
      /\b(urgent|immediately|act now|final warning|last notice|within \d+ (hours?|minutes?)|today only)\b/i,
      /\b(account (will be |has been )?(suspended|locked|frozen|terminated|closed)|legal action|arrest warrant)\b/i,
    ],
    detail: 'Uses coercive deadlines or account suspension/legal threats to force hasty action.',
  },
  {
    id: 'se-payment-request',
    category: 'financial_request',
    label: 'High-Risk / Irreversible Payment Request',
    severity: 'high',
    patterns: [
      /\b(gift ?card|itunes card|google play card|steam card|wire transfer|western union|moneygram|zelle|crypto|usdt|bitcoin|btc)\b.{0,45}\b(pay|send|deposit|transfer|fee|settlement|beneficiary)\b/i,
      /\b(update|change)\b.{0,30}\b(beneficiary|routing number|bank account|wire instructions)\b/i,
    ],
    detail: 'Requests payment via gift cards, cryptocurrency, or altered wire transfer details.',
  },
  {
    id: 'se-advance-fee',
    category: 'advance_fee',
    label: 'Advance-Fee / Upfront Release Payment Cue',
    severity: 'high',
    patterns: [
      /\b(processing fee|clearance fee|customs fee|release fee|activation fee|tax deposit|shipping fee)\b.{0,40}\b(unlock|claim|release|receive|transfer)\b/i,
      /\b(pay|deposit|send)\b.{0,30}\b(small fee|refundable deposit|training fee|equipment fee)\b/i,
    ],
    detail: 'Conditions prize, inheritance, delivery, or job payout on an upfront fee.',
  },
  {
    id: 'se-fake-job',
    category: 'fake_job',
    label: 'Suspicious Job Offer / Recruiting Red Flags',
    severity: 'medium',
    requiresCorroboration: true,
    patterns: [
      /\b(remote (data entry|clerk|assistant|task)|part[- ]time|work from home)\b.{0,65}\b(\$\d{3,4}\s*(per|\/)\s*(day|week)|daily pay|no experience required|instant hire)\b/i,
      /\b(telegram|whatsapp)\b.{0,40}\b(hr manager|recruiter|interview|onboarding|job offer)\b/i,
      /\b(check|cheque)\b.{0,35}\b(purchase equipment|home office supplies|vendor)\b/i,
    ],
    detail:
      'Exhibits common recruiting scam traits (unusually high daily pay, messaging-app-only HR onboarding, or upfront equipment check/fee language).',
  },
  {
    id: 'se-lottery-prize',
    category: 'lottery_scam',
    label: 'Unsolicited Lottery / Prize Claim Lure',
    severity: 'medium',
    requiresCorroboration: true,
    patterns: [
      /\b(congratulations|you have won|selected as a winner|lucky winner)\b.{0,50}\b(lottery|sweepstakes|grant|prize|iphone|cash reward|\$[\d,]+)\b/i,
      /\b(claim your (prize|winnings|reward)|unclaimed funds)\b/i,
    ],
    detail: 'Claims unexpected lottery, grant, or prize winnings requiring action to claim.',
  },
  {
    id: 'se-fake-scholarship',
    category: 'fake_scholarship',
    label: 'Suspicious Scholarship / Grant Guarantee',
    severity: 'medium',
    requiresCorroboration: true,
    patterns: [
      /\b(guaranteed scholarship|100% scholarship|student grant approved)\b/i,
      /\b(scholarship|tuition grant)\b.{0,50}\b(application fee|registration fee|processing fee|bank details)\b/i,
    ],
    detail: 'Promises guaranteed scholarship funds or pairs educational grants with fee/bank requests.',
  },
  {
    id: 'se-investment-fraud',
    category: 'investment_fraud',
    label: 'Guaranteed / High-Yield Investment Claim',
    severity: 'high',
    patterns: [
      /\b(guaranteed (returns?|profit|roi)|risk[- ]free (investment|trading)|double your (money|crypto|bitcoin)|100% profit)\b/i,
      /\b(\d{2,3}%\s*(daily|weekly|monthly)\s*(return|profit|yield))\b/i,
    ],
    detail: 'Promises guaranteed, risk-free, or unrealistic periodic investment returns.',
  },
  {
    id: 'se-unrealistic-discount',
    category: 'unrealistic_discount',
    label: 'Extreme / Unrealistic Discount Claim',
    severity: 'low',
    requiresCorroboration: true,
    patterns: [
      /\b((8[5-9]|9[0-9])%\s*off|clearance sale\s*\$[1-9]\b|free luxury|limited 5 minutes)\b/i,
    ],
    detail: 'Uses extreme percentage markdowns that warrant store authenticity verification (insufficient alone to prove fraud).',
  },
  {
    id: 'se-impersonation',
    category: 'impersonation',
    label: 'Authority / Brand Impersonation Cues',
    severity: 'medium',
    requiresCorroboration: true,
    patterns: [
      /\b(irs|federal reserve|customs department|fedex|dhl|usps|microsoft support|apple security|paypal security|bank security team)\b/i,
    ],
    detail: 'References high-trust government, courier, tech, or banking entities.',
  },
];

export interface SocialEngineeringAnalysis {
  indicators: AnalysisIndicator[];
  evidence: AnalysisEvidence[];
  corroboratedOfferOrScamSignalCount: number;
  highSeveritySignalCount: number;
}

export function analyzeSocialEngineeringText(text: string): SocialEngineeringAnalysis {
  const indicators: AnalysisIndicator[] = [];
  const evidence: AnalysisEvidence[] = [];

  for (const rule of SIGNAL_RULES) {
    let matchedText: string | null = null;
    for (const pattern of rule.patterns) {
      const match = text.match(pattern);
      if (match?.[0]) {
        matchedText = match[0].trim();
        break;
      }
    }

    if (matchedText) {
      indicators.push({
        id: rule.id,
        category: rule.category,
        label: rule.label,
        severity: rule.severity,
        status: 'detected',
        source: 'deterministic',
        detail: rule.detail,
      });

      evidence.push({
        id: `ev-${rule.id}`,
        label: rule.label,
        value: matchedText,
        source: 'deterministic',
        highlight: rule.severity === 'high' || rule.severity === 'medium',
      });
    }
  }

  const highSeveritySignalCount = indicators.filter((i) => i.severity === 'high').length;
  const nonOfferSignals = indicators.filter(
    (i) =>
      i.category === 'urgency' ||
      i.category === 'otp_theft' ||
      i.category === 'credential_harvesting' ||
      i.category === 'financial_request' ||
      i.category === 'advance_fee'
  ).length;

  // Evidence-based check: an unusual offer (e.g. job/discount/scholarship) becomes a corroborated
  // scam indicator when paired with payment, credential, urgency, or advance-fee pressure.
  const corroboratedOfferOrScamSignalCount =
    highSeveritySignalCount + (nonOfferSignals > 0 && indicators.length >= 2 ? 1 : 0);

  return {
    indicators,
    evidence,
    corroboratedOfferOrScamSignalCount,
    highSeveritySignalCount,
  };
}
