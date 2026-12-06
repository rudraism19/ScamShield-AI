import type {
  EvidenceFinding,
  ExplanationLanguage,
  GeminiStructuredOutput,
  IndicatorCategory,
  IndicatorExplanation,
  RiskLevel,
  ThreatCategory,
  VerificationStatus,
} from '../types/analysis.types.js';
import type { AggregatedEvidence } from './evidence.service.js';

const WHY_SUSPICIOUS_EN: Record<IndicatorCategory, string> = {
  phishing:
    'Phishing cues attempt to trick recipients into opening deceptive links or disclosing sensitive account access.',
  urgency:
    'Artificial deadlines and threats of account suspension or legal penalties pressure victims to act before verifying.',
  otp_theft:
    'One-Time Passcodes (OTPs), PINs, and CVV numbers bypass login protections and enable instant unauthorized transfers.',
  credential_harvesting:
    'Requests for passwords, SSNs, or wallet recovery phrases allow attackers to take over accounts permanently.',
  impersonation:
    'Impersonating trusted banks, couriers, tech companies, or executives exploits user trust to bypass scrutiny.',
  fake_offer:
    'Promotional lures with unusually favorable terms can mask credential or payment collection traps.',
  fake_job:
    'Scammers use high-pay remote job offers, messaging-app-only interviews, and upfront supply fees to extract money or PII.',
  advance_fee:
    'Requiring an upfront processing, customs, or activation payment before releasing promised funds is a hallmark of advance-fee fraud.',
  lottery_scam:
    'Unexpected lottery or sweepstakes wins are commonly used to lure victims into paying fake release taxes or sharing bank details.',
  fake_scholarship:
    'Legitimate educational grants do not ask students to pay upfront registration fees or provide sensitive bank credentials.',
  investment_fraud:
    'Promises of guaranteed, risk-free, or unusually high daily returns indicate fraudulent investment schemes.',
  unrealistic_discount:
    'Extreme markdown claims may direct buyers to counterfeit storefronts or card-skimming checkouts.',
  financial_request:
    'Requests for gift cards, cryptocurrency, or changed wire-transfer routing details use irreversible payment rails.',
  url_structure:
    'Structural URL anomalies (such as HTTP, IP hosts, @ obfuscation, or Punycode) can obscure the real destination.',
  reputation:
    'External threat-intelligence feeds track domains and URLs previously reported for phishing or malware distribution.',
  authentication:
    'Without verified email authentication headers (SPF/DKIM/DMARC), sender identity claims cannot be cryptographically confirmed.',
  social_engineering:
    'Psychological manipulation patterns aim to override normal caution and trigger hasty compliance.',
};

const WHY_SUSPICIOUS_HI: Record<IndicatorCategory, string> = {
  phishing:
    'फ़िशिंग संकेत उपयोगकर्ताओं को नकली लिंक खोलने या संवेदनशील खाता जानकारी देने के लिए भ्रमित करते हैं।',
  urgency:
    'खाता बंद होने की धमकी या कम समय की समय-सीमा व्यक्ति को बिना जांच किए जल्दबाजी में कदम उठाने पर मजबूर करती है।',
  otp_theft:
    'वन-टाइम पासकोड (OTP), PIN या CVV साझा करने से सुरक्षा परत टूट जाती है और तुरंत अनधिकृत लेनदेन हो सकता है।',
  credential_harvesting:
    'पासवर्ड, पहचान संख्या या वॉलेट रिकवरी वाक्यांश मांगना खाते पर पूर्ण कब्जे का प्रयास हो सकता है।',
  impersonation:
    'बैंक, कूरियर या जानी-मानी कंपनी का रूप धारण करके धोखेबाज़ पीड़ित का भरोसा जीतने की कोशिश करते हैं।',
  fake_offer:
    'अत्यधिक आकर्षक या अवास्तविक ऑफ़र अक्सर भुगतान या व्यक्तिगत डेटा चुराने का जाल होते हैं।',
  fake_job:
    'नकली नौकरी प्रस्तावों में बिना अनुभव भारी वेतन, टेलीग्राम/व्हाट्सएप पर भर्ती और शुरुआती शुल्क की मांग आम संकेत हैं।',
  advance_fee:
    'किसी इनाम, नौकरी या फंड को जारी करने से पहले प्रोसेसिंग या कस्टम शुल्क मांगना एडवांस-फी धोखाधड़ी का प्रमुख लक्षण है।',
  lottery_scam:
    'अनचाही लॉटरी या इनाम जीतने के दावे अक्सर नकली टैक्स या शुल्क वसूलने के लिए किए जाते हैं।',
  fake_scholarship:
    'वैध छात्रवृत्तियों के लिए पंजीकरण शुल्क या बैंक विवरण नहीं मांगे जाते।',
  investment_fraud:
    'बिना जोखिम के गारंटीड या अत्यधिक दैनिक रिटर्न का वादा निवेश धोखाधड़ी का संकेत है।',
  unrealistic_discount:
    'असामान्य रूप से भारी छूट नकली वेबसाइटों या कार्ड डेटा चोरी की ओर ले जा सकती है।',
  financial_request:
    'गिफ्ट कार्ड, क्रिप्टो या बदले हुए बैंक वायर खाते से भुगतान मांगना वापस न होने वाले लेनदेन का जोखिम बढ़ाता है।',
  url_structure:
    'URL की संरचना संबंधी असामान्यताएं (जैसे बिना HTTPS, IP पता, या संदिग्ध डोमेन) असली गंतव्य को छिपा सकती हैं।',
  reputation:
    'बाहरी थ्रेट-इंटेलिजेंस फ़ीड पहले से रिपोर्ट किए गए फ़िशिंग या मैलवेयर URL को चिह्नित करते हैं।',
  authentication:
    'पेस्ट किए गए ईमेल पाठ से SPF, DKIM और DMARC प्रमाणीकरण की क्रिप्टोग्राफ़िक पुष्टि नहीं की जा सकती।',
  social_engineering:
    'मनोवैज्ञानिक दबाव की तकनीकें उपयोगकर्ता की सामान्य सतर्कता को कम करने के लिए उपयोग की जाती हैं।',
};

const WHY_SUSPICIOUS_HINGLISH: Record<IndicatorCategory, string> = {
  phishing:
    'Phishing cues users ko fake link open karne ya sensitive account details submit karne ke liye trick karte hain.',
  urgency:
    'Nakli deadline ya account block hone ka darr dikha kar bina verify kiye jaldi action lene ka pressure dala jata hai.',
  otp_theft:
    'OTP, card PIN ya CVV share karne se security bypass ho jati hai aur turant unauthorized transaction ho sakta hai.',
  credential_harvesting:
    'Password, identity number ya wallet recovery phrase mangna account takeover ki koshish ho sakti hai.',
  impersonation:
    'Trusted bank, courier ya company ka naam use karke bharosa jeetne ki koshish ki ja rahi hai.',
  fake_offer:
    'Had se zyada attractive ya unrealistic offers aksar payment ya data chori ka trap hote hain.',
  fake_job:
    'Fake job scams me bina experience high daily pay, sirf Telegram/WhatsApp chat interview aur registration fee mangna common hai.',
  advance_fee:
    'Prize, loan ya job release karne se pehle processing ya deposit fee mangna advance-fee fraud ka clear sign hai.',
  lottery_scam:
    'Anjaan lottery ya prize jeetne ke claim aksar fake tax ya release charges wasoolne ke liye kiye jate hain.',
  fake_scholarship:
    'Genuine scholarship programs registration fee ya bank login details nahi mangte.',
  investment_fraud:
    'Risk-free aur guaranteed high daily returns ka vaada aksar investment scam hota hai.',
  unrealistic_discount:
    'Bahut bhari discount claims fake shopping sites ya card-skimming checkouts par le ja sakte hain.',
  financial_request:
    'Gift card, crypto ya badle hue bank transfer details se payment mangna irreversible loss ka risk badhata hai.',
  url_structure:
    'URL ki suspicious structure (jaise bina HTTPS, IP address ya odd domain) asli destination ko chhupa sakti hai.',
  reputation:
    'External threat-intelligence feeds is URL ya domain ko pehle se reported phishing/malware list me dikhate hain.',
  authentication:
    'Paste kiye gaye email text se SPF, DKIM aur DMARC signatures cryptographically verify nahi ho sakte.',
  social_engineering:
    'Psychological manipulation patterns normal caution ko kam karke turant compliance karwane ki koshish karte hain.',
};

function buildUncertainNote(
  finding: EvidenceFinding,
  aggregated: AggregatedEvidence,
  lang: ExplanationLanguage
): string {
  const unavailableSources = Object.entries(aggregated.sourceStatuses)
    .filter(([, entry]) => entry.status === 'unavailable' || entry.status === 'rate_limited' || entry.status === 'timeout')
    .map(([name]) => name);

  if (finding.verificationStatus === 'CONFIRMED_THREAT') {
    if (lang === 'hi') {
      return 'बाहरी थ्रेट फ़ीड द्वारा इसकी पुष्टि हो चुकी है; हालांकि विशिष्ट वेबसाइट सामग्री की लाइव जांच सुरक्षा कारणों से नहीं की गई है।';
    }
    if (lang === 'hinglish') {
      return 'External threat feed ne isse confirm kiya hai; safety ke liye live destination webpage crawl nahi kiya gaya hai.';
    }
    return 'Threat list membership is confirmed; live webpage contents were intentionally not fetched to avoid unsafe crawling.';
  }

  if (finding.category === 'url_structure') {
    if (lang === 'hi') {
      return 'केवल URL की संरचना असामान्य होने से दुर्भावना सिद्ध नहीं होती; यह तभी निश्चित होता है जब प्रतिष्ठा फ़ीड या व्यवहार इसे पुष्ट करें।';
    }
    if (lang === 'hinglish') {
      return 'Sirf suspicious URL structure se malicious intent prove nahi hota jab tak reputation feeds ya content corroborate na karein.';
    }
    return 'Structural URL traits alone do not prove malicious intent without corroborating threat-feed or behavioral evidence.';
  }

  if (unavailableSources.length > 0) {
    if (lang === 'hi') {
      return `कुछ बाहरी स्रोत (${unavailableSources.join(', ')}) उपलब्ध न होने के कारण पूर्ण क्रॉस-सत्यापन सीमित रहा।`;
    }
    if (lang === 'hinglish') {
      return `Kuch external sources (${unavailableSources.join(', ')}) available nahi hone ke karan poora cross-verification incomplete raha.`;
    }
    return `Full external cross-verification is incomplete because ${unavailableSources.join(', ')} did not return results.`;
  }

  if (lang === 'hi') {
    return 'भाषाई या पैटर्न संकेत संदिग्ध व्यवहार दिखाते हैं, इसलिए प्रेषक की आधिकारिक माध्यम से स्वतंत्र पुष्टि आवश्यक है।';
  }
  if (lang === 'hinglish') {
    return 'Language aur pattern cues suspicious behavior dikhate hain, isliye official app ya number se independent verification zaroori hai.';
  }
  return 'Pattern and semantic indicators highlight elevated risk, so independent confirmation through an official channel remains advisable.';
}

export function generateExplanations(params: {
  findings: EvidenceFinding[];
  aggregated: AggregatedEvidence;
  riskScore: number;
  riskLevel: RiskLevel;
  categories: ThreatCategory[];
  verificationStatus: VerificationStatus;
  geminiData: GeminiStructuredOutput | null;
  language: ExplanationLanguage;
}): {
  summary: string;
  explanation: string;
  indicatorExplanations: IndicatorExplanation[];
} {
  const {
    findings,
    aggregated,
    riskScore,
    riskLevel,
    categories,
    verificationStatus,
    geminiData,
    language,
  } = params;

  const detectedFindings = findings.filter(
    (f) =>
      f.verificationStatus === 'CONFIRMED_THREAT' ||
      f.verificationStatus === 'SUSPICIOUS_INDICATOR'
  );

  const indicatorExplanations: IndicatorExplanation[] = detectedFindings.map((finding) => {
    const evidenceList =
      finding.supportingEvidence.length > 0
        ? finding.supportingEvidence
        : [finding.description];

    return {
      indicatorId: finding.id,
      indicator: finding.indicator,
      verificationStatus: finding.verificationStatus,
      whatWasDetected:
        language === 'hi'
          ? `${finding.indicator}: ${finding.description}`
          : language === 'hinglish'
            ? `${finding.indicator} detected: ${finding.description}`
            : `${finding.indicator} — ${finding.description}`,
      whereItAppeared: finding.whereAppeared,
      whySuspicious:
        language === 'hi'
          ? WHY_SUSPICIOUS_HI[finding.category]
          : language === 'hinglish'
            ? WHY_SUSPICIOUS_HINGLISH[finding.category]
            : WHY_SUSPICIOUS_EN[finding.category],
      supportingEvidence: evidenceList,
      whatRemainsUncertain: buildUncertainNote(finding, aggregated, language),
    };
  });

  const unavailableEntries = Object.entries(aggregated.sourceStatuses).filter(
    ([, entry]) =>
      entry.status === 'unavailable' ||
      entry.status === 'rate_limited' ||
      entry.status === 'timeout' ||
      entry.status === 'error'
  );

  const unavailableNames = unavailableEntries.map(([name]) => name);

  // Use Gemini narrative when Gemini completed cleanly, augmented with honest uncertainty notes
  if (geminiData && aggregated.sourceStatuses.gemini.status === 'completed') {
    const extraUncertainty: string[] = [];

    if (aggregated.conflictingSignals) {
      extraUncertainty.push(
        language === 'hi'
          ? 'ध्यान दें: उपलब्ध स्रोतों के बीच परस्पर विरोधी संकेत मिले हैं, इसलिए परिणाम की स्वतंत्र पुष्टि करें।'
          : language === 'hinglish'
            ? 'Note: Available sources me conflicting signals mile hain, isliye official channel se independently confirm zaroor karein.'
            : 'Note: Available sources returned partially conflicting signals; verify independently before trusting.'
      );
    }

    if (unavailableNames.length > 0) {
      extraUncertainty.push(
        language === 'hi'
          ? `अनिश्चितता: बाहरी स्रोत (${unavailableNames.join(', ')}) इस जांच के दौरान उपलब्ध नहीं थे।`
          : language === 'hinglish'
            ? `Uncertainty note: External source(s) (${unavailableNames.join(', ')}) is scan ke dauran available nahi the.`
            : `Uncertainty note: External source(s) (${unavailableNames.join(', ')}) were unavailable during this scan.`
      );
    }

    return {
      summary: geminiData.summary,
      explanation: [geminiData.explanation, ...extraUncertainty].join(' '),
      indicatorExplanations,
    };
  }

  // Deterministic clear narrative when Gemini is unavailable or skipped
  if (language === 'hi') {
    const categoryText =
      categories.length > 0 ? categories.join(', ') : 'कोई विशिष्ट खतरा श्रेणी नहीं';
    const summary =
      detectedFindings.length > 0
        ? `जोखिम स्कोर ${riskScore}/100 (${riskLevel}) — ${detectedFindings.length} संदिग्ध/पुष्ट संकेत मिले (${categoryText})।`
        : verificationStatus === 'INCONCLUSIVE'
          ? `बाहरी AI या प्रतिष्ठा स्रोत उपलब्ध न होने के कारण जांच अनिर्णीत है (स्कोर ${riskScore}/100)।`
          : `उपलब्ध जांचों में कोई ज्ञात खतरा नहीं मिला (जोखिम स्कोर ${riskScore}/100, ${riskLevel})।`;

    const details =
      detectedFindings.length > 0
        ? `जांच में ${detectedFindings.map((f) => f.indicator).join(', ')} जैसे संकेत पाए गए।`
        : 'निर्धारित नियम जांच में कोई स्पष्ट धोखाधड़ी या फ़िशिंग पैटर्न नहीं मिला।';

    const uncertainty =
      unavailableNames.length > 0
        ? ` अनिश्चितता: ${unavailableNames.join(', ')} उपलब्ध न होने के कारण इस सामग्री को पूरी तरह सुरक्षित नहीं माना जा सकता।`
        : '';

    return {
      summary,
      explanation: `${details}${uncertainty}`,
      indicatorExplanations,
    };
  }

  if (language === 'hinglish') {
    const categoryText =
      categories.length > 0 ? categories.join(', ') : 'Koi specific threat category nahi';
    const summary =
      detectedFindings.length > 0
        ? `Risk score ${riskScore}/100 (${riskLevel}) — ${detectedFindings.length} suspicious ya confirmed signal(s) mile (${categoryText}).`
        : verificationStatus === 'INCONCLUSIVE'
          ? `External AI ya reputation feeds available nahi hone ke karan check inconclusive raha (Score ${riskScore}/100).`
          : `Available checks me koi known threat nahi mila (Risk score ${riskScore}/100, ${riskLevel}).`;

    const details =
      detectedFindings.length > 0
        ? `Is scan me yeh indicators mile hain: ${detectedFindings.map((f) => f.indicator).join('; ')}.`
        : 'Deterministic rules ko koi obvious OTP theft, urgency trap, fake offer ya URL anomaly nahi mili.';

    const uncertainty =
      unavailableNames.length > 0
        ? ` Uncertainty note: ${unavailableNames.join(', ')} available nahi hone ki wajah se missing data ko safe proof nahi mana ja sakta.`
        : '';

    return {
      summary,
      explanation: `${details}${uncertainty}`,
      indicatorExplanations,
    };
  }

  const categoryText = categories.length > 0 ? categories.join(', ') : 'None classified';
  const summary =
    detectedFindings.length > 0
      ? `Risk score ${riskScore}/100 (${riskLevel}) based on ${detectedFindings.length} detected indicator(s) across: ${categoryText}.`
      : verificationStatus === 'INCONCLUSIVE'
        ? `Assessment inconclusive (${riskScore}/100) because external verification sources were unavailable.`
        : `No known threats detected in available checks (Risk score ${riskScore}/100, ${riskLevel}).`;

  const indicatorListText =
    detectedFindings.length > 0
      ? `Observed indicators: ${detectedFindings.map((f) => f.indicator).join('; ')}.`
      : 'Deterministic screening found no explicit credential-theft, urgency coercion, fake-offer, or structural anomalies.';

  const uncertaintyText =
    unavailableNames.length > 0
      ? ` Remaining uncertainty: ${unavailableNames.join(', ')} could not be queried, so missing data is never treated as proof of safety.`
      : '';

  return {
    summary,
    explanation: `${indicatorListText}${uncertaintyText}`,
    indicatorExplanations,
  };
}
