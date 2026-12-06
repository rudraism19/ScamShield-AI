import type {
  EvidenceFinding,
  RiskLevel,
  RiskSignalBucket,
  ScoreBreakdownItem,
  VirusTotalResult,
} from '../types/analysis.types.js';

export interface RiskScoringWeights {
  confirmedMaliciousUrl: number;
  otpOrCredentialTheft: number;
  urgencyAndManipulation: number;
  brandImpersonation: number;
  fakeOffersAndRewards: number;
  suspiciousDomainCharacteristics: number;
}

export const DEFAULT_RISK_SCORING_WEIGHTS: RiskScoringWeights = {
  confirmedMaliciousUrl: 40,
  otpOrCredentialTheft: 20,
  urgencyAndManipulation: 10,
  brandImpersonation: 10,
  fakeOffersAndRewards: 10,
  suspiciousDomainCharacteristics: 10,
};

export const SCORING_METHODOLOGY_NOTE =
  'Deterministic capped-bucket risk score (0-100) computed from verified evidence across six non-overlapping categories (max weights: Confirmed Malicious URL 40, OTP/Credential Theft 20, Urgency/Manipulation 10, Brand Impersonation 10, Fake Offers/Rewards 10, Suspicious Domain Characteristics 10). Overlapping indicators in the same bucket are capped to prevent double counting, and missing/unavailable APIs never lower the score. A risk score is not a probability of fraud.';

export function classifyRiskLevel(score: number): RiskLevel {
  if (score >= 75) return 'CRITICAL';
  if (score >= 50) return 'HIGH';
  if (score >= 25) return 'MODERATE';
  return 'LOW';
}

const BUCKET_META: Record<
  Exclude<RiskSignalBucket, 'none'>,
  { weightKey: keyof RiskScoringWeights; label: string }
> = {
  confirmed_malicious_url: {
    weightKey: 'confirmedMaliciousUrl',
    label: 'Confirmed Malicious URL Reputation',
  },
  otp_or_credential_theft: {
    weightKey: 'otpOrCredentialTheft',
    label: 'OTP or Credential Theft',
  },
  urgency_and_manipulation: {
    weightKey: 'urgencyAndManipulation',
    label: 'Urgency & Manipulation',
  },
  brand_impersonation: {
    weightKey: 'brandImpersonation',
    label: 'Brand Impersonation',
  },
  fake_offers_and_rewards: {
    weightKey: 'fakeOffersAndRewards',
    label: 'Fake Offers & Rewards',
  },
  suspicious_domain_characteristics: {
    weightKey: 'suspiciousDomainCharacteristics',
    label: 'Suspicious Domain Characteristics',
  },
};

function computeBucketPoints(
  bucket: Exclude<RiskSignalBucket, 'none'>,
  bucketFindings: EvidenceFinding[],
  maxWeight: number,
  virusTotal?: VirusTotalResult
): number {
  if (bucketFindings.length === 0 || maxWeight <= 0) return 0;

  if (bucket === 'confirmed_malicious_url') {
    const hasAuthoritativeFeedMatch = bucketFindings.some(
      (f) =>
        f.verificationStatus === 'CONFIRMED_THREAT' &&
        (f.source === 'safe_browsing' || f.source === 'urlhaus' || f.source === 'phishtank')
    );
    if (hasAuthoritativeFeedMatch) return maxWeight;

    const vtMalicious = virusTotal?.stats?.malicious ?? 0;
    if (vtMalicious >= 3) return maxWeight;
    if (vtMalicious >= 1) return Math.round(maxWeight * 0.75);
    return Math.round(maxWeight * 0.6);
  }

  const hasCriticalOrHigh = bucketFindings.some(
    (f) => f.severity === 'critical' || f.severity === 'high'
  );
  const hasMedium = bucketFindings.some((f) => f.severity === 'medium');

  if (bucket === 'otp_or_credential_theft') {
    if (hasCriticalOrHigh) return maxWeight;
    if (hasMedium) return Math.round(maxWeight * 0.7);
    return Math.round(maxWeight * 0.4);
  }

  if (bucket === 'suspicious_domain_characteristics') {
    // Each independent domain structure flag contributes incrementally up to maxWeight
    const structuralPoints = bucketFindings.reduce((sum, f) => {
      if (f.severity === 'high' || f.severity === 'critical') return sum + 6;
      if (f.severity === 'medium') return sum + 4;
      return sum + 3;
    }, 0);
    return Math.min(maxWeight, structuralPoints);
  }

  if (bucket === 'fake_offers_and_rewards') {
    // Unusual offers without corroboration receive minimal weight; corroborated or high-severity scams earn full bucket weight
    const distinctSignals = bucketFindings.length;
    if (hasCriticalOrHigh || distinctSignals >= 2) return maxWeight;
    if (hasMedium) return Math.round(maxWeight * 0.6);
    return Math.round(maxWeight * 0.4);
  }

  // urgency_and_manipulation & brand_impersonation
  if (hasCriticalOrHigh) return maxWeight;
  if (hasMedium) return Math.min(maxWeight, bucketFindings.length >= 2 ? maxWeight : Math.round(maxWeight * 0.8));
  return Math.round(maxWeight * 0.4);
}

export interface RiskScoringResult {
  riskScore: number;
  riskLevel: RiskLevel;
  scoreBreakdown: ScoreBreakdownItem[];
  scoringMethodologyNote: string;
}

export function calculateRiskScore(
  findings: EvidenceFinding[],
  options: {
    weights?: Partial<RiskScoringWeights>;
    virusTotal?: VirusTotalResult;
  } = {}
): RiskScoringResult {
  const weights: RiskScoringWeights = {
    ...DEFAULT_RISK_SCORING_WEIGHTS,
    ...options.weights,
  };

  // Canonicalize order so identical evidence sets always yield identical calculations
  const activeFindings = findings
    .filter(
      (f) =>
        f.signalBucket !== 'none' &&
        (f.verificationStatus === 'CONFIRMED_THREAT' ||
          f.verificationStatus === 'SUSPICIOUS_INDICATOR')
    )
    .sort((a, b) => a.id.localeCompare(b.id));

  const breakdown: ScoreBreakdownItem[] = [];
  let rawTotal = 0;

  const bucketKeys = Object.keys(BUCKET_META) as Array<Exclude<RiskSignalBucket, 'none'>>;
  for (const bucket of bucketKeys) {
    const meta = BUCKET_META[bucket];
    const maxWeight = Math.max(0, weights[meta.weightKey]);
    const matching = activeFindings.filter((f) => f.signalBucket === bucket);
    const points = Math.min(
      maxWeight,
      computeBucketPoints(bucket, matching, maxWeight, options.virusTotal)
    );

    if (points > 0) {
      rawTotal += points;
      breakdown.push({
        bucket,
        label: meta.label,
        points,
        maxWeight,
        matchedIndicators: Array.from(new Set(matching.map((m) => m.indicator))).sort(),
      });
    }
  }

  const riskScore = Math.max(0, Math.min(100, Math.round(rawTotal)));
  return {
    riskScore,
    riskLevel: classifyRiskLevel(riskScore),
    scoreBreakdown: breakdown,
    scoringMethodologyNote: SCORING_METHODOLOGY_NOTE,
  };
}
