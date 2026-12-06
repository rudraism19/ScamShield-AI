import type {
  ConfidenceAssessment,
  ConfidenceLevel,
  EvidenceFinding,
  ExplanationLanguage,
} from '../types/analysis.types.js';
import type { AggregatedEvidence } from './evidence.service.js';

export function assessConfidence(params: {
  aggregated: AggregatedEvidence;
  findings: EvidenceFinding[];
  language?: ExplanationLanguage;
}): ConfidenceAssessment {
  const { aggregated, findings } = params;
  const lang = params.language ?? 'en';

  const supportingEvidenceCount = aggregated.evidenceCards.filter(
    (card) =>
      card.source !== 'deterministic' ||
      card.highlight ||
      card.label.includes('URL') ||
      card.label.includes('Sender')
  ).length;

  const confirmedCount = findings.filter(
    (f) => f.verificationStatus === 'CONFIRMED_THREAT'
  ).length;

  const suspiciousWithQuotes = findings.filter(
    (f) =>
      f.verificationStatus === 'SUSPICIOUS_INDICATOR' && f.supportingEvidence.length > 0
  ).length;

  const evidenceQuality: ConfidenceLevel =
    confirmedCount > 0 || (suspiciousWithQuotes >= 2 && supportingEvidenceCount >= 2)
      ? 'HIGH'
      : suspiciousWithQuotes >= 1 ||
          (aggregated.availableSourcesCount >= 2 && supportingEvidenceCount >= 1)
        ? 'MODERATE'
        : 'LOW';

  const { independentSourcesCount, availableSourcesCount, totalApplicableSources, conflictingSignals } =
    aggregated;

  const agreement: ConfidenceAssessment['factors']['agreement'] = conflictingSignals
    ? 'CONFLICTING'
    : availableSourcesCount <= 1
      ? totalApplicableSources > 1
        ? 'INSUFFICIENT_SOURCES'
        : 'SINGLE_SOURCE'
      : independentSourcesCount >= 2
        ? 'AGREE'
        : 'PARTIAL';

  let level: ConfidenceLevel;
  if (conflictingSignals) {
    level = confirmedCount > 0 ? 'MODERATE' : 'LOW';
  } else if (
    confirmedCount > 0 &&
    independentSourcesCount >= 2 &&
    availableSourcesCount >= 2
  ) {
    level = 'HIGH';
  } else if (
    independentSourcesCount >= 2 &&
    availableSourcesCount >= Math.max(2, Math.ceil(totalApplicableSources * 0.6)) &&
    (evidenceQuality === 'HIGH' || evidenceQuality === 'MODERATE')
  ) {
    level = 'HIGH';
  } else if (
    availableSourcesCount >= 2 ||
    (independentSourcesCount >= 1 && evidenceQuality !== 'LOW')
  ) {
    level = 'MODERATE';
  } else {
    level = 'LOW';
  }

  const unavailableCount = Math.max(0, totalApplicableSources - availableSourcesCount);

  const explanation =
    lang === 'hi'
      ? buildHindiConfidenceExplanation({
          level,
          agreement,
          independentSourcesCount,
          availableSourcesCount,
          totalApplicableSources,
          unavailableCount,
          supportingEvidenceCount,
        })
      : lang === 'hinglish'
        ? buildHinglishConfidenceExplanation({
            level,
            agreement,
            independentSourcesCount,
            availableSourcesCount,
            totalApplicableSources,
            unavailableCount,
            supportingEvidenceCount,
          })
        : buildEnglishConfidenceExplanation({
            level,
            agreement,
            independentSourcesCount,
            availableSourcesCount,
            totalApplicableSources,
            unavailableCount,
            supportingEvidenceCount,
          });

  return {
    level,
    explanation,
    factors: {
      evidenceQuality,
      independentSourcesCount,
      availableSourcesCount,
      totalApplicableSources,
      agreement,
      supportingEvidenceCount,
    },
  };
}

function buildEnglishConfidenceExplanation(args: {
  level: ConfidenceLevel;
  agreement: ConfidenceAssessment['factors']['agreement'];
  independentSourcesCount: number;
  availableSourcesCount: number;
  totalApplicableSources: number;
  unavailableCount: number;
  supportingEvidenceCount: number;
}): string {
  const availabilityText = `${args.availableSourcesCount} of ${args.totalApplicableSources} applicable source(s) responded across ${args.independentSourcesCount} independent inspection group(s), backed by ${args.supportingEvidenceCount} evidence item(s).`;

  if (args.agreement === 'CONFLICTING') {
    return `Confidence is ${args.level} because available sources reported conflicting signals. ${availabilityText}`;
  }

  if (args.unavailableCount > 0) {
    return `Confidence is ${args.level} because ${args.unavailableCount} applicable external source(s) were unavailable or unconfigured. ${availabilityText}`;
  }

  if (args.agreement === 'AGREE') {
    return `Confidence is ${args.level} with consistent agreement across available inspection sources. ${availabilityText}`;
  }

  return `Confidence is ${args.level} based on current source availability and supporting evidence. ${availabilityText}`;
}

function buildHindiConfidenceExplanation(args: {
  level: ConfidenceLevel;
  agreement: ConfidenceAssessment['factors']['agreement'];
  independentSourcesCount: number;
  availableSourcesCount: number;
  totalApplicableSources: number;
  unavailableCount: number;
  supportingEvidenceCount: number;
}): string {
  const levelHindi =
    args.level === 'HIGH' ? 'उच्च (HIGH)' : args.level === 'MODERATE' ? 'मध्यम (MODERATE)' : 'कम (LOW)';
  const base = `${args.totalApplicableSources} में से ${args.availableSourcesCount} लागू स्रोतों ने प्रतिक्रिया दी (${args.independentSourcesCount} स्वतंत्र जांच समूह, ${args.supportingEvidenceCount} सहायक साक्ष्य)।`;

  if (args.agreement === 'CONFLICTING') {
    return `विश्वसनीयता स्तर ${levelHindi} है क्योंकि उपलब्ध स्रोतों के संकेतों में विरोधाभास है। ${base}`;
  }
  if (args.unavailableCount > 0) {
    return `विश्वसनीयता स्तर ${levelHindi} है क्योंकि ${args.unavailableCount} बाहरी स्रोत उपलब्ध नहीं थे या कॉन्फ़िगर नहीं थे। ${base}`;
  }
  return `उपलब्ध जांच स्रोतों की सहमति और साक्ष्यों के आधार पर विश्वसनीयता स्तर ${levelHindi} है। ${base}`;
}

function buildHinglishConfidenceExplanation(args: {
  level: ConfidenceLevel;
  agreement: ConfidenceAssessment['factors']['agreement'];
  independentSourcesCount: number;
  availableSourcesCount: number;
  totalApplicableSources: number;
  unavailableCount: number;
  supportingEvidenceCount: number;
}): string {
  const levelLabel =
    args.level === 'HIGH' ? 'HIGH (Strong)' : args.level === 'MODERATE' ? 'MODERATE (Medium)' : 'LOW';
  const base = `${args.totalApplicableSources} me se ${args.availableSourcesCount} applicable sources ne response diya (${args.independentSourcesCount} independent verification groups, ${args.supportingEvidenceCount} supporting evidence items).`;

  if (args.agreement === 'CONFLICTING') {
    return `Confidence level ${levelLabel} hai kyunki available sources me alag-alag signals mile hain. ${base}`;
  }
  if (args.unavailableCount > 0) {
    return `Confidence level ${levelLabel} hai kyunki ${args.unavailableCount} external source(s) is scan me available ya configured nahi the. ${base}`;
  }
  return `Available inspection sources ke agreement aur supporting evidence ke basis par confidence level ${levelLabel} hai. ${base}`;
}
