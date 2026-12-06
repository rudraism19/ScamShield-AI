import type {
  EvidenceFinding,
  RiskLevel,
  SafeBrowsingResult,
  ThreatCategory,
} from '../types/analysis.types.js';

export const SUPPORTED_THREAT_CATEGORIES: readonly ThreatCategory[] = [
  'Phishing',
  'Financial fraud',
  'Identity theft',
  'OTP theft',
  'Credential harvesting',
  'Fake job offers',
  'Advance-fee fraud',
  'Lottery scams',
  'Investment fraud indicators',
  'Brand impersonation',
  'Social engineering',
  'Malware distribution',
  'Suspicious but unclassified',
] as const;

export function classifyThreatCategories(params: {
  findings: EvidenceFinding[];
  riskLevel: RiskLevel;
  safeBrowsing?: SafeBrowsingResult;
}): ThreatCategory[] {
  const categories = new Set<ThreatCategory>();

  const active = params.findings.filter(
    (f) =>
      f.verificationStatus === 'CONFIRMED_THREAT' ||
      f.verificationStatus === 'SUSPICIOUS_INDICATOR'
  );

  for (const f of active) {
    const text = `${f.indicator} ${f.description}`.toLowerCase();

    switch (f.category) {
      case 'phishing':
        categories.add('Phishing');
        break;
      case 'otp_theft':
        categories.add('OTP theft');
        categories.add('Phishing');
        break;
      case 'credential_harvesting':
        categories.add('Credential harvesting');
        categories.add('Phishing');
        if (/\b(ssn|social security|identity|aadhaar|pan card|passport)\b/i.test(text)) {
          categories.add('Identity theft');
        }
        break;
      case 'financial_request':
        categories.add('Financial fraud');
        break;
      case 'fake_job':
        categories.add('Fake job offers');
        categories.add('Social engineering');
        break;
      case 'advance_fee':
        categories.add('Advance-fee fraud');
        categories.add('Financial fraud');
        break;
      case 'lottery_scam':
        categories.add('Lottery scams');
        categories.add('Financial fraud');
        break;
      case 'investment_fraud':
        categories.add('Investment fraud indicators');
        categories.add('Financial fraud');
        break;
      case 'fake_offer':
      case 'fake_scholarship':
      case 'unrealistic_discount':
        categories.add('Social engineering');
        if (/\b(fee|deposit|payment|bank)\b/i.test(text)) {
          categories.add('Financial fraud');
        }
        break;
      case 'impersonation':
        categories.add('Brand impersonation');
        break;
      case 'urgency':
      case 'social_engineering':
        categories.add('Social engineering');
        break;
      case 'reputation':
        if (
          f.source === 'urlhaus' ||
          /\b(malware|unwanted_software|trojan|ransomware|potentially_harmful)\b/i.test(text)
        ) {
          categories.add('Malware distribution');
        }
        if (/\b(social_engineering|phish)\b/i.test(text)) {
          categories.add('Phishing');
        }
        break;
      case 'url_structure':
      case 'authentication':
        break;
    }
  }

  if (params.safeBrowsing?.status === 'matched') {
    for (const threat of params.safeBrowsing.threats) {
      if (threat === 'SOCIAL_ENGINEERING') categories.add('Phishing');
      if (threat === 'MALWARE' || threat === 'UNWANTED_SOFTWARE' || threat === 'POTENTIALLY_HARMFUL_APPLICATION') {
        categories.add('Malware distribution');
      }
    }
  }

  if (categories.size === 0 && (active.length > 0 || params.riskLevel !== 'LOW')) {
    categories.add('Suspicious but unclassified');
  }

  // Return in consistent canonical order
  return SUPPORTED_THREAT_CATEGORIES.filter((cat) => categories.has(cat));
}
