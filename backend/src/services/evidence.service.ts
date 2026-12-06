import type {
  EvidenceCardItem,
  EvidenceFinding,
  EvidenceSource,
  FindingVerificationStatus,
  GeminiProviderSummary,
  GeminiStructuredOutput,
  IndicatorCategory,
  IndicatorSeverity,
  ReputationSourceResult,
  RiskSignalBucket,
  SafeBrowsingResult,
  SourceStatusEntry,
  VirusTotalResult,
} from '../types/analysis.types.js';

export interface DeterministicFindingInput {
  id: string;
  category: IndicatorCategory;
  label: string;
  severity: IndicatorSeverity;
  status: 'detected' | 'clear' | 'unverified' | 'unavailable';
  detail: string;
  supportingEvidence?: string[];
  whereAppeared: string;
}

export interface DeterministicEvidenceInput {
  id: string;
  label: string;
  value: string;
  highlight?: boolean;
}

export interface AggregateEvidenceInput {
  mode: 'message' | 'url' | 'email' | 'screenshot' | 'combined';
  deterministicFindings: DeterministicFindingInput[];
  deterministicEvidence: DeterministicEvidenceInput[];
  geminiData: GeminiStructuredOutput | null;
  geminiProvider: GeminiProviderSummary;
  safeBrowsing: SafeBrowsingResult;
  virusTotal: VirusTotalResult;
  urlHaus: ReputationSourceResult;
  phishTank: ReputationSourceResult;
  reputationTargetUrl?: string;
}

export interface AggregatedEvidence {
  findings: EvidenceFinding[];
  evidenceCards: EvidenceCardItem[];
  sourceStatuses: {
    deterministic: SourceStatusEntry;
    gemini: SourceStatusEntry;
    safeBrowsing: SourceStatusEntry;
    virusTotal: SourceStatusEntry;
    urlHaus: SourceStatusEntry;
    phishTank: SourceStatusEntry;
  };
  confirmedReputationMatch: boolean;
  conflictingSignals: boolean;
  independentSourcesCount: number;
  availableSourcesCount: number;
  totalApplicableSources: number;
}

export function mapCategoryToBucket(
  category: IndicatorCategory,
  verificationStatus: FindingVerificationStatus
): RiskSignalBucket {
  if (
    verificationStatus === 'NO_KNOWN_THREAT' ||
    verificationStatus === 'SOURCE_UNAVAILABLE' ||
    verificationStatus === 'UNVERIFIED_CLAIM'
  ) {
    return 'none';
  }

  switch (category) {
    case 'reputation':
      return verificationStatus === 'CONFIRMED_THREAT'
        ? 'confirmed_malicious_url'
        : 'suspicious_domain_characteristics';
    case 'otp_theft':
    case 'credential_harvesting':
    case 'phishing':
      return 'otp_or_credential_theft';
    case 'urgency':
    case 'financial_request':
    case 'social_engineering':
      return 'urgency_and_manipulation';
    case 'impersonation':
      return 'brand_impersonation';
    case 'fake_offer':
    case 'fake_job':
    case 'advance_fee':
    case 'lottery_scam':
    case 'fake_scholarship':
    case 'investment_fraud':
    case 'unrealistic_discount':
      return 'fake_offers_and_rewards';
    case 'url_structure':
      return 'suspicious_domain_characteristics';
    case 'authentication':
      return 'none';
  }
}

function mapDeterministicVerificationStatus(
  status: DeterministicFindingInput['status']
): FindingVerificationStatus {
  switch (status) {
    case 'detected':
      return 'SUSPICIOUS_INDICATOR';
    case 'clear':
      return 'NO_KNOWN_THREAT';
    case 'unverified':
      return 'UNVERIFIED_CLAIM';
    case 'unavailable':
      return 'SOURCE_UNAVAILABLE';
  }
}

function buildUrlReputationFindings(input: AggregateEvidenceInput): {
  findings: EvidenceFinding[];
  cards: EvidenceCardItem[];
  confirmedMatch: boolean;
  reputationClaimsSafeCount: number;
  reputationConfirmedCount: number;
} {
  const findings: EvidenceFinding[] = [];
  const cards: EvidenceCardItem[] = [];
  const target = input.reputationTargetUrl ?? 'Submitted URL';
  let reputationConfirmedCount = 0;
  let reputationClaimsSafeCount = 0;

  // 1. Google Safe Browsing v5
  if (input.safeBrowsing.status === 'matched') {
    reputationConfirmedCount += 1;
    findings.push({
      id: 'rep-safe-browsing',
      source: 'safe_browsing',
      category: 'reputation',
      signalBucket: 'confirmed_malicious_url',
      indicator: 'Google Safe Browsing v5 Threat Match',
      description: input.safeBrowsing.message,
      severity: 'critical',
      verificationStatus: 'CONFIRMED_THREAT',
      supportingEvidence: [...input.safeBrowsing.threats, target],
      whereAppeared: 'URL threat-intelligence feed (Safe Browsing v5)',
      highlight: true,
    });
    cards.push({
      id: 'card-sb-match',
      source: 'safe_browsing',
      label: 'Safe Browsing v5 Match',
      value: `${input.safeBrowsing.threats.join(', ')} (${target})`,
      verificationStatus: 'CONFIRMED_THREAT',
      highlight: true,
    });
  } else if (input.safeBrowsing.status === 'no_match') {
    reputationClaimsSafeCount += 1;
    findings.push({
      id: 'rep-safe-browsing-clear',
      source: 'safe_browsing',
      category: 'reputation',
      signalBucket: 'none',
      indicator: 'Google Safe Browsing v5 Check',
      description: input.safeBrowsing.message,
      severity: 'info',
      verificationStatus: 'NO_KNOWN_THREAT',
      supportingEvidence: [target],
      whereAppeared: 'URL threat-intelligence feed (Safe Browsing v5)',
    });
  } else if (
    input.safeBrowsing.status === 'unavailable' ||
    input.safeBrowsing.status === 'rate_limited' ||
    input.safeBrowsing.status === 'skipped'
  ) {
    findings.push({
      id: 'rep-safe-browsing-unavail',
      source: 'safe_browsing',
      category: 'reputation',
      signalBucket: 'none',
      indicator: 'Google Safe Browsing v5 Unavailable',
      description: input.safeBrowsing.message,
      severity: 'info',
      verificationStatus: 'SOURCE_UNAVAILABLE',
      supportingEvidence: [target],
      whereAppeared: 'URL threat-intelligence feed (Safe Browsing v5)',
    });
  }

  // 2. VirusTotal v3
  if (input.virusTotal.status === 'completed' && input.virusTotal.stats) {
    const { malicious, suspicious, harmless, undetected } = input.virusTotal.stats;
    if (malicious > 0) {
      reputationConfirmedCount += 1;
      findings.push({
        id: 'rep-virustotal-malicious',
        source: 'virustotal',
        category: 'reputation',
        signalBucket: 'confirmed_malicious_url',
        indicator: `VirusTotal Malicious Consensus (${malicious} engine${malicious > 1 ? 's' : ''})`,
        description: input.virusTotal.message,
        severity: malicious >= 3 ? 'critical' : 'high',
        verificationStatus: 'CONFIRMED_THREAT',
        supportingEvidence: [
          `${malicious} malicious, ${suspicious} suspicious, ${harmless} harmless, ${undetected} undetected`,
          target,
        ],
        whereAppeared: 'VirusTotal multi-engine URL report',
        highlight: true,
      });
      cards.push({
        id: 'card-vt-stats',
        source: 'virustotal',
        label: 'VirusTotal Engine Verdict',
        value: `${malicious} malicious • ${suspicious} suspicious • ${harmless} harmless`,
        verificationStatus: 'CONFIRMED_THREAT',
        highlight: true,
      });
    } else if (suspicious > 0) {
      findings.push({
        id: 'rep-virustotal-suspicious',
        source: 'virustotal',
        category: 'reputation',
        signalBucket: 'suspicious_domain_characteristics',
        indicator: `VirusTotal Suspicious Flags (${suspicious} engine${suspicious > 1 ? 's' : ''})`,
        description: input.virusTotal.message,
        severity: 'medium',
        verificationStatus: 'SUSPICIOUS_INDICATOR',
        supportingEvidence: [`${suspicious} suspicious, ${harmless} harmless`, target],
        whereAppeared: 'VirusTotal multi-engine URL report',
        highlight: true,
      });
      cards.push({
        id: 'card-vt-stats',
        source: 'virustotal',
        label: 'VirusTotal Engine Verdict',
        value: `${malicious} malicious • ${suspicious} suspicious • ${harmless} harmless`,
        verificationStatus: 'SUSPICIOUS_INDICATOR',
        highlight: true,
      });
    } else {
      reputationClaimsSafeCount += 1;
      findings.push({
        id: 'rep-virustotal-clear',
        source: 'virustotal',
        category: 'reputation',
        signalBucket: 'none',
        indicator: 'VirusTotal Vendor Consensus',
        description: input.virusTotal.message,
        severity: 'info',
        verificationStatus: 'NO_KNOWN_THREAT',
        supportingEvidence: [`${harmless} harmless, ${undetected} undetected`, target],
        whereAppeared: 'VirusTotal multi-engine URL report',
      });
      cards.push({
        id: 'card-vt-stats',
        source: 'virustotal',
        label: 'VirusTotal Engine Verdict',
        value: `${malicious} malicious • ${suspicious} suspicious • ${harmless} harmless`,
        verificationStatus: 'NO_KNOWN_THREAT',
      });
    }
  } else if (
    input.virusTotal.status === 'pending' ||
    input.virusTotal.status === 'unavailable' ||
    input.virusTotal.status === 'rate_limited' ||
    input.virusTotal.status === 'not_found'
  ) {
    findings.push({
      id: 'rep-virustotal-unavail',
      source: 'virustotal',
      category: 'reputation',
      signalBucket: 'none',
      indicator: 'VirusTotal Report Status',
      description: input.virusTotal.message,
      severity: 'info',
      verificationStatus:
        input.virusTotal.status === 'pending' ? 'UNVERIFIED_CLAIM' : 'SOURCE_UNAVAILABLE',
      supportingEvidence: [target],
      whereAppeared: 'VirusTotal multi-engine URL report',
    });
  }

  // 3. URLhaus
  if (input.urlHaus.status === 'matched') {
    reputationConfirmedCount += 1;
    findings.push({
      id: 'rep-urlhaus-match',
      source: 'urlhaus',
      category: 'reputation',
      signalBucket: 'confirmed_malicious_url',
      indicator: 'URLhaus Malware Distribution Match',
      description: input.urlHaus.message,
      severity: 'critical',
      verificationStatus: 'CONFIRMED_THREAT',
      supportingEvidence: [...input.urlHaus.threats, target],
      whereAppeared: 'URLhaus threat feed',
      highlight: true,
    });
    cards.push({
      id: 'card-urlhaus',
      source: 'urlhaus',
      label: 'URLhaus Record',
      value: `${input.urlHaus.threats.join(', ')} (${target})`,
      verificationStatus: 'CONFIRMED_THREAT',
      highlight: true,
    });
  } else if (input.urlHaus.status === 'no_match') {
    reputationClaimsSafeCount += 1;
    findings.push({
      id: 'rep-urlhaus-clear',
      source: 'urlhaus',
      category: 'reputation',
      signalBucket: 'none',
      indicator: 'URLhaus Malware Feed Check',
      description: input.urlHaus.message,
      severity: 'info',
      verificationStatus: 'NO_KNOWN_THREAT',
      supportingEvidence: [target],
      whereAppeared: 'URLhaus threat feed',
    });
  } else if (
    input.urlHaus.status === 'unavailable' ||
    input.urlHaus.status === 'rate_limited' ||
    input.urlHaus.status === 'skipped'
  ) {
    findings.push({
      id: 'rep-urlhaus-unavail',
      source: 'urlhaus',
      category: 'reputation',
      signalBucket: 'none',
      indicator: 'URLhaus Unavailable',
      description: input.urlHaus.message,
      severity: 'info',
      verificationStatus: 'SOURCE_UNAVAILABLE',
      supportingEvidence: [target],
      whereAppeared: 'URLhaus threat feed',
    });
  }

  // 4. PhishTank
  if (input.phishTank.status === 'matched') {
    reputationConfirmedCount += 1;
    findings.push({
      id: 'rep-phishtank-match',
      source: 'phishtank',
      category: 'phishing',
      signalBucket: 'confirmed_malicious_url',
      indicator: 'PhishTank Verified Phishing Match',
      description: input.phishTank.message,
      severity: 'critical',
      verificationStatus: 'CONFIRMED_THREAT',
      supportingEvidence: [...input.phishTank.threats, target],
      whereAppeared: 'PhishTank community feed',
      highlight: true,
    });
    cards.push({
      id: 'card-phishtank',
      source: 'phishtank',
      label: 'PhishTank Listing',
      value: `Verified Phishing (${target})`,
      verificationStatus: 'CONFIRMED_THREAT',
      highlight: true,
    });
  } else if (input.phishTank.status === 'no_match') {
    reputationClaimsSafeCount += 1;
    findings.push({
      id: 'rep-phishtank-clear',
      source: 'phishtank',
      category: 'reputation',
      signalBucket: 'none',
      indicator: 'PhishTank Lookup',
      description: input.phishTank.message,
      severity: 'info',
      verificationStatus: 'NO_KNOWN_THREAT',
      supportingEvidence: [target],
      whereAppeared: 'PhishTank community feed',
    });
  } else if (
    input.phishTank.status === 'unavailable' ||
    input.phishTank.status === 'rate_limited' ||
    input.phishTank.status === 'skipped'
  ) {
    findings.push({
      id: 'rep-phishtank-unavail',
      source: 'phishtank',
      category: 'reputation',
      signalBucket: 'none',
      indicator: 'PhishTank Unavailable',
      description: input.phishTank.message,
      severity: 'info',
      verificationStatus: 'SOURCE_UNAVAILABLE',
      supportingEvidence: [target],
      whereAppeared: 'PhishTank community feed',
    });
  }

  return {
    findings,
    cards,
    confirmedMatch: reputationConfirmedCount > 0,
    reputationClaimsSafeCount,
    reputationConfirmedCount,
  };
}

function normalizeCorrelatedFindings(rawFindings: EvidenceFinding[]): EvidenceFinding[] {
  const merged = new Map<string, EvidenceFinding>();
  const result: EvidenceFinding[] = [];

  for (const finding of rawFindings) {
    // Only deduplicate overlapping threat/suspicious findings sharing a non-'none' signal bucket + similar category
    if (
      finding.signalBucket === 'none' ||
      finding.verificationStatus === 'NO_KNOWN_THREAT' ||
      finding.verificationStatus === 'SOURCE_UNAVAILABLE' ||
      finding.verificationStatus === 'UNVERIFIED_CLAIM'
    ) {
      result.push(finding);
      continue;
    }

    // Keep distinct reputation feeds separate as provenance records while letting riskScoring cap the bucket.
    // Keep distinct deterministic structural rules separate, and merge Gemini tactics when they repeat an
    // existing deterministic signalBucket::category.
    const isReputationFeed =
      finding.source === 'safe_browsing' ||
      finding.source === 'virustotal' ||
      finding.source === 'urlhaus' ||
      finding.source === 'phishtank';

    if (isReputationFeed) {
      result.push(finding);
      continue;
    }

    const dedupKey =
      finding.source === 'deterministic'
        ? `${finding.signalBucket}::${finding.category}::${finding.id}`
        : `${finding.signalBucket}::${finding.category}`;

    // If Gemini echoes a bucket+category already detected deterministically, merge into that deterministic finding
    const existingDeterministic =
      finding.source === 'gemini'
        ? Array.from(merged.entries()).find(([k]) =>
            k.startsWith(`${finding.signalBucket}::${finding.category}::`)
          )?.[1]
        : undefined;

    const existing = existingDeterministic ?? merged.get(dedupKey);
    if (!existing) {
      merged.set(dedupKey, {
        ...finding,
        corroboratedBy: [finding.source],
        supportingEvidence: Array.from(new Set(finding.supportingEvidence)),
      });
    } else {
      const targetKey = existingDeterministic
        ? `${existing.signalBucket}::${existing.category}::${existing.id}`
        : dedupKey;
      const sources = new Set<EvidenceSource>([
        ...(existing.corroboratedBy ?? [existing.source]),
        finding.source,
      ]);
      const combinedEvidence = Array.from(
        new Set([...existing.supportingEvidence, ...finding.supportingEvidence])
      );
      const rank = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };
      const higherSeverity =
        rank[finding.severity] > rank[existing.severity] ? finding.severity : existing.severity;

      merged.set(targetKey, {
        ...existing,
        severity: higherSeverity,
        corroboratedBy: Array.from(sources),
        supportingEvidence: combinedEvidence,
        description:
          existing.description === finding.description
            ? existing.description
            : `${existing.description} Corroborated by ${finding.source}: ${finding.description}`,
      });
    }
  }

  return [...result, ...merged.values()];
}

export function aggregateEvidence(input: AggregateEvidenceInput): AggregatedEvidence {
  const rawFindings: EvidenceFinding[] = [];
  const evidenceCards: EvidenceCardItem[] = [];

  // 1. Deterministic findings
  for (const det of input.deterministicFindings) {
    const verificationStatus = mapDeterministicVerificationStatus(det.status);
    rawFindings.push({
      id: det.id,
      source: 'deterministic',
      category: det.category,
      signalBucket: mapCategoryToBucket(det.category, verificationStatus),
      indicator: det.label,
      description: det.detail,
      severity: det.severity,
      verificationStatus,
      supportingEvidence: det.supportingEvidence ?? [],
      whereAppeared: det.whereAppeared,
      highlight: verificationStatus === 'SUSPICIOUS_INDICATOR',
    });
  }

  for (const ev of input.deterministicEvidence) {
    evidenceCards.push({
      id: ev.id,
      source: 'deterministic',
      label: ev.label,
      value: ev.value,
      verificationStatus: ev.highlight ? 'SUSPICIOUS_INDICATOR' : 'UNVERIFIED_CLAIM',
      highlight: ev.highlight,
    });
  }

  // 2. External URL reputation findings
  const rep = buildUrlReputationFindings(input);
  rawFindings.push(...rep.findings);
  evidenceCards.push(...rep.cards);

  // 3. Gemini AI semantic findings (avoiding circular echo of URL reputation already counted!)
  const whereGemini =
    input.mode === 'screenshot'
      ? 'Uploaded screenshot visual & text content'
      : input.mode === 'email'
        ? 'Submitted email headers & body'
        : input.mode === 'url'
          ? 'Target URL string & user context'
          : input.mode === 'combined'
            ? 'Combined submitted artifacts'
            : 'Submitted message text';

  if (input.geminiData && input.geminiProvider.status === 'completed') {
    for (let idx = 0; idx < input.geminiData.detectedTactics.length; idx += 1) {
      const tactic = input.geminiData.detectedTactics[idx];
      // Prevent Gemini from echoing a Safe Browsing / VirusTotal reputation match as a separate credential/reputation bucket
      const isEchoedReputation =
        tactic.category === 'reputation' && rep.confirmedMatch;
      if (isEchoedReputation) {
        continue;
      }

      const verificationStatus: FindingVerificationStatus = 'SUSPICIOUS_INDICATOR';
      rawFindings.push({
        id: `gem-ind-${idx + 1}`,
        source: 'gemini',
        category: tactic.category,
        signalBucket: mapCategoryToBucket(tactic.category, verificationStatus),
        indicator: tactic.label,
        description: tactic.detail,
        severity: tactic.severity,
        verificationStatus,
        supportingEvidence: input.geminiData.evidenceQuotes.slice(0, 3),
        whereAppeared: whereGemini,
        highlight: tactic.severity === 'high' || tactic.severity === 'medium',
      });
    }

    for (let idx = 0; idx < input.geminiData.evidenceQuotes.length; idx += 1) {
      const quote = input.geminiData.evidenceQuotes[idx];
      evidenceCards.push({
        id: `gem-ev-${idx + 1}`,
        source: 'gemini',
        label: 'AI Observed Evidence',
        value: quote,
        verificationStatus:
          input.geminiData.classification === 'legitimate'
            ? 'NO_KNOWN_THREAT'
            : 'SUSPICIOUS_INDICATOR',
        highlight: input.geminiData.classification !== 'legitimate',
      });
    }
  } else if (
    input.geminiProvider.status === 'unavailable' ||
    input.geminiProvider.status === 'rate_limited' ||
    input.geminiProvider.status === 'timeout' ||
    input.geminiProvider.status === 'error'
  ) {
    rawFindings.push({
      id: 'gem-unavailable',
      source: 'gemini',
      category: 'social_engineering',
      signalBucket: 'none',
      indicator: 'Gemini AI Semantic Analysis Unavailable',
      description: input.geminiProvider.message,
      severity: 'info',
      verificationStatus: 'SOURCE_UNAVAILABLE',
      supportingEvidence: [],
      whereAppeared: whereGemini,
    });
  }

  const findings = normalizeCorrelatedFindings(rawFindings);

  // Deduplicate evidence cards with identical normalized source+value
  const dedupCardsMap = new Map<string, EvidenceCardItem>();
  for (const card of evidenceCards) {
    const key = `${card.source}::${card.value.trim().toLowerCase()}`;
    if (!dedupCardsMap.has(key)) {
      dedupCardsMap.set(key, card);
    }
  }

  const sourceStatuses = {
    deterministic: {
      status: 'completed' as const,
      message: `Deterministic rule checks evaluated (${input.deterministicFindings.length} signals).`,
    },
    gemini: {
      status: input.geminiProvider.status,
      model: input.geminiProvider.model,
      message: input.geminiProvider.message,
    },
    safeBrowsing: {
      status: input.safeBrowsing.status,
      threats: input.safeBrowsing.threats,
      message: input.safeBrowsing.message,
    },
    virusTotal: {
      status: input.virusTotal.status,
      stats: input.virusTotal.stats,
      message: input.virusTotal.message,
    },
    urlHaus: {
      status: input.urlHaus.status,
      threats: input.urlHaus.threats,
      message: input.urlHaus.message,
    },
    phishTank: {
      status: input.phishTank.status,
      threats: input.phishTank.threats,
      message: input.phishTank.message,
    },
  };

  // Count applicable & available independent sources
  const applicableEntries = Object.entries(sourceStatuses).filter(
    ([, entry]) =>
      entry.status !== 'not_applicable' &&
      entry.status !== 'not_configured' &&
      entry.status !== 'skipped'
  );

  const availableEntries = applicableEntries.filter(
    ([, entry]) =>
      entry.status === 'completed' ||
      entry.status === 'matched' ||
      entry.status === 'no_match'
  );

  // Independent source clusters:
  // 1) deterministic checks, 2) Gemini AI, 3) URL threat-intel consensus cluster (all URL feeds grouped as 1 cluster unless reporting independent signals, or up to 2 if URL reputation + AI + deterministic)
  let independentSourcesCount = 1; // deterministic always runs
  if (sourceStatuses.gemini.status === 'completed') {
    independentSourcesCount += 1;
  }
  const hasAnyReputationReply =
    sourceStatuses.safeBrowsing.status === 'matched' ||
    sourceStatuses.safeBrowsing.status === 'no_match' ||
    sourceStatuses.virusTotal.status === 'completed' ||
    sourceStatuses.urlHaus.status === 'matched' ||
    sourceStatuses.urlHaus.status === 'no_match' ||
    sourceStatuses.phishTank.status === 'matched' ||
    sourceStatuses.phishTank.status === 'no_match';
  if (hasAnyReputationReply) {
    independentSourcesCount += 1;
  }

  // Detect conflicting signals across sources
  const hasHighDetOrReputationThreat =
    rep.confirmedMatch ||
    findings.some(
      (f) =>
        f.source === 'deterministic' &&
        f.verificationStatus === 'SUSPICIOUS_INDICATOR' &&
        (f.severity === 'high' || f.severity === 'critical')
    );

  const geminiSaysSafe =
    input.geminiProvider.status === 'completed' &&
    input.geminiData?.classification === 'legitimate';
  const geminiSaysScam =
    input.geminiProvider.status === 'completed' &&
    input.geminiData?.classification === 'likely_scam';

  const conflictingReputation =
    rep.reputationConfirmedCount > 0 && rep.reputationClaimsSafeCount > 0;
  const conflictingAiVsSignals =
    (geminiSaysSafe && hasHighDetOrReputationThreat) ||
    (geminiSaysScam &&
      rep.reputationConfirmedCount === 0 &&
      rep.reputationClaimsSafeCount >= 2 &&
      !findings.some((f) => f.source === 'deterministic' && f.verificationStatus === 'SUSPICIOUS_INDICATOR'));

  return {
    findings,
    evidenceCards: Array.from(dedupCardsMap.values()),
    sourceStatuses,
    confirmedReputationMatch: rep.confirmedMatch,
    conflictingSignals: conflictingReputation || conflictingAiVsSignals,
    independentSourcesCount,
    availableSourcesCount: availableEntries.length,
    totalApplicableSources: applicableEntries.length,
  };
}
