import type {
  AnyDisplayReport,
  ExplanationLanguage,
  IndicatorExplanation,
  VerificationStatus,
} from '@/types/scan.types';

export interface LanguageOption {
  value: ExplanationLanguage;
  label: string;
  shortLabel: string;
  description: string;
}

export const LANGUAGE_OPTIONS: LanguageOption[] = [
  {
    value: 'en',
    label: 'English',
    shortLabel: 'EN',
    description: 'Clear technical & consumer guidance in English',
  },
  {
    value: 'hi',
    label: 'हिन्दी (Hindi)',
    shortLabel: 'हिन्दी',
    description: 'सरल और स्पष्ट हिंदी (देवनागरी) में सुरक्षा सलाह',
  },
  {
    value: 'hinglish',
    label: 'Hinglish',
    shortLabel: 'Hinglish',
    description: 'Simple conversational Hindi-English mix (Roman script)',
  },
];

export function formatLanguageLabel(language: ExplanationLanguage): string {
  return LANGUAGE_OPTIONS.find((opt) => opt.value === language)?.label ?? 'English';
}

const ACTIONS_EN = {
  phishing: [
    'Do not click suspicious links or submit forms inside the message/email.',
    'Do not enter your username, password, or personal details on pages reached via unverified links.',
    'Verify the request directly by typing the official website address or using the official mobile app.',
  ],
  otpTheft: [
    'Never share One-Time Passcodes (OTPs), card PINs, or CVV numbers with anyone—banks and support agents never ask for them.',
    'If you already shared an OTP or PIN, contact your bank or service provider immediately through their official helpline to lock your account.',
  ],
  credentialHarvesting: [
    'If you entered your password on a suspicious page, change it immediately on the official service and revoke active sessions.',
    'Enable app-based or hardware multi-factor authentication (MFA) on your accounts.',
  ],
  financialFraud: [
    'Stop all further payments, wire transfers, gift-card purchases, or cryptocurrency transfers immediately.',
    'If financial fraud has occurred in India, call the National Cyber Crime Helpline at 1930 immediately and file a complaint at https://cybercrime.gov.in.',
    'Contact your bank or payment provider through verified official channels to request a transaction freeze or dispute.',
    'Preserve all evidence including transaction IDs, UTR/reference numbers, sender accounts, and chat screenshots.',
  ],
  fakeJob: [
    'Verify any job offer directly on the company’s official careers website before sharing identity documents.',
    'Never pay upfront onboarding, training, background-check, or equipment fees for a job offer.',
  ],
  malware: [
    'Do not download, open, or execute files, APKs, or scripts from this URL.',
    'If a file was already downloaded or opened, run a full antivirus/EDR scan and disconnect sensitive accounts.',
  ],
  brandImpersonation: [
    'Cross-check the sender domain carefully against the official organization domain rather than relying on the display name.',
  ],
  inconclusive: [
    'Treat this unverified artifact cautiously because one or more verification sources were unavailable.',
    'Confirm legitimacy independently via an official phone number or trusted portal before acting.',
  ],
  lowRisk: [
    'No immediate threat indicators were found, but continue practicing standard caution before sharing sensitive data.',
  ],
};

const ACTIONS_HI = {
  phishing: [
    'संदिग्ध लिंक पर क्लिक न करें और किसी अनजान वेब पेज पर फ़ॉर्म न भरें।',
    'अविश्वसनीय लिंक से खुले पेज पर अपना पासवर्ड, यूज़रनेम या व्यक्तिगत विवरण दर्ज न करें।',
    'किसी भी अनुरोध की पुष्टि केवल आधिकारिक वेबसाइट स्वयं टाइप करके या आधिकारिक मोबाइल ऐप से करें।',
  ],
  otpTheft: [
    'अपना OTP, कार्ड PIN या CVV कभी भी किसी के साथ साझा न करें—कोई भी वैध बैंक या सहायता टीम यह नहीं मांगती।',
    'यदि आपने पहले ही OTP या PIN साझा कर दिया है, तो तुरंत अपने बैंक की आधिकारिक हेल्पलाइन पर संपर्क कर खाता/कार्ड ब्लॉक कराएं।',
  ],
  credentialHarvesting: [
    'यदि आपने संदिग्ध पेज पर पासवर्ड डाला है, तो तुरंत आधिकारिक वेबसाइट पर जाकर पासवर्ड बदलें और सक्रिय सत्र बंद करें।',
    'अपने महत्वपूर्ण खातों पर मल्टी-फ़ैक्टर प्रमाणीकरण (MFA) सक्रिय करें।',
  ],
  financialFraud: [
    'आगे कोई भी भुगतान, बैंक ट्रांसफर, गिफ्ट कार्ड या क्रिप्टो भेजना तुरंत रोक दें।',
    'यदि भारत में वित्तीय धोखाधड़ी हुई है, तो तुरंत राष्ट्रीय साइबर अपराध हेल्पलाइन नंबर 1930 पर कॉल करें और https://cybercrime.gov.in पर शिकायत दर्ज करें।',
    'लेनदेन रोकने या विवाद दर्ज करने के लिए तुरंत आधिकारिक माध्यम से अपने बैंक या भुगतान प्रदाता से संपर्क करें।',
    'लेनदेन ID, UTR नंबर, प्रेषक खाता विवरण और चैट के स्क्रीनशॉट जैसे सभी साक्ष्य सुरक्षित रखें।',
  ],
  fakeJob: [
    'पहचान दस्तावेज़ साझा करने से पहले नौकरी के प्रस्ताव की पुष्टि कंपनी की आधिकारिक करियर वेबसाइट पर करें।',
    'नौकरी पाने के लिए कभी भी शुरुआती पंजीकरण, प्रशिक्षण या उपकरण शुल्क का भुगतान न करें।',
  ],
  malware: [
    'इस लिंक से कोई भी फ़ाइल, APK या प्रोग्राम डाउनलोड या इंस्टॉल न करें।',
    'यदि कोई फ़ाइल पहले ही डाउनलोड हो गई है, तो तुरंत विश्वसनीय एंटीवायरस से पूरा सिस्टम स्कैन करें।',
  ],
  brandImpersonation: [
    'केवल डिस्प्ले नाम पर भरोसा न करें; प्रेषक का वास्तविक ईमेल/वेबसाइट डोमेन ध्यान से जांचें।',
  ],
  inconclusive: [
    'एक या अधिक जांच स्रोत उपलब्ध न होने के कारण इस सामग्री को लेकर सावधानी बरतें।',
    'कार्रवाई करने से पहले आधिकारिक फोन नंबर या विश्वसनीय पोर्टल से स्वतंत्र रूप से पुष्टि करें।',
  ],
  lowRisk: [
    'फिलहाल कोई स्पष्ट खतरा संकेत नहीं मिला है, फिर भी संवेदनशील जानकारी साझा करते समय सामान्य सतर्कता बनाए रखें।',
  ],
};

const ACTIONS_HINGLISH = {
  phishing: [
    'Suspicious link par click bilkul mat karein aur anjaan page par koi form submit na karein.',
    'Unverified links se khulne wale pages par username, password ya personal details enter na karein.',
    'Hamesha official website khud browser me type karein ya official mobile app se verify karein.',
  ],
  otpTheft: [
    'Apna OTP, card PIN ya CVV kisi ke sath share mat karein — genuine banks ya support team kabhi OTP nahi mangte.',
    'Agar aapne galti se OTP ya PIN share kar diya hai, toh turant bank ke official helpline par call karke card/account block karwayein.',
  ],
  credentialHarvesting: [
    'Agar aapne suspicious page par password dala hai, toh turant official site par jaakar password change karein aur active sessions logout karein.',
    'Apne important accounts par app-based ya hardware MFA (Multi-Factor Authentication) ON karein.',
  ],
  financialFraud: [
    'Koi bhi aur payment, UPI/bank transfer, gift card ya crypto bhejna turant rok dein.',
    'Agar India me financial fraud hua hai, toh turant National Cyber Crime Helpline number 1930 par call karein aur https://cybercrime.gov.in par complaint register karein.',
    'Official channels se apne bank ya payment provider ko contact karke transaction freeze ya dispute request karein.',
    'Transaction ID, UTR reference number, sender account aur chat screenshots safe saboot ke roop me preserve karein.',
  ],
  fakeJob: [
    'Identity documents ya resume share karne se pehle company ki official careers website par job offer zaroor verify karein.',
    'Job ke liye kabhi bhi registration, training, ya equipment deposit fee pehle pay na karein.',
  ],
  malware: [
    'Is URL se koi bhi file, APK ya script download ya install na karein.',
    'Agar file pehle hi download ya open ho chuki hai, toh turant trusted antivirus scan chalayein aur sensitive accounts disconnect karein.',
  ],
  brandImpersonation: [
    'Sirf display name par bharosa na karein; sender ka actual email domain aur website domain carefully match karein.',
  ],
  inconclusive: [
    'Ek ya zyada external sources available na hone ki wajah se is content ko lekar extra caution rakhein.',
    'Action lene se pehle official phone number ya verified portal se independently confirm karein.',
  ],
  lowRisk: [
    'Abhi koi immediate threat signal nahi mila hai, phir bhi sensitive data share karte samay normal savdhani rakhein.',
  ],
};

function generateLocalizedRecommendations(
  categories: string[],
  riskLevel: AnyDisplayReport['riskLevel'],
  verificationStatus: VerificationStatus,
  language: ExplanationLanguage
): string[] {
  const pack =
    language === 'hi' ? ACTIONS_HI : language === 'hinglish' ? ACTIONS_HINGLISH : ACTIONS_EN;
  const recs = new Set<string>();
  const has = (cat: string) => categories.includes(cat);

  if (has('Phishing')) pack.phishing.forEach((r) => recs.add(r));
  if (has('OTP theft')) pack.otpTheft.forEach((r) => recs.add(r));
  if (has('Credential harvesting') || has('Identity theft')) {
    pack.credentialHarvesting.forEach((r) => recs.add(r));
  }
  if (
    has('Financial fraud') ||
    has('Advance-fee fraud') ||
    has('Lottery scams') ||
    has('Investment fraud indicators')
  ) {
    pack.financialFraud.forEach((r) => recs.add(r));
  }
  if (has('Fake job offers')) pack.fakeJob.forEach((r) => recs.add(r));
  if (has('Malware distribution')) pack.malware.forEach((r) => recs.add(r));
  if (has('Brand impersonation')) pack.brandImpersonation.forEach((r) => recs.add(r));

  if (recs.size === 0 && (riskLevel !== 'LOW' || categories.length > 0)) {
    pack.phishing.forEach((r) => recs.add(r));
    pack.inconclusive.forEach((r) => recs.add(r));
  }
  if (recs.size === 0 && verificationStatus === 'INCONCLUSIVE') {
    pack.inconclusive.forEach((r) => recs.add(r));
  }
  if (recs.size === 0) {
    pack.lowRisk.forEach((r) => recs.add(r));
  }

  return Array.from(recs).slice(0, 12);
}

const WHY_SUSPICIOUS_MAP: Record<ExplanationLanguage, Record<string, string>> = {
  en: {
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
  },
  hi: {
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
  },
  hinglish: {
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
  },
};

function buildLocalizedConfidenceText(
  report: AnyDisplayReport,
  language: ExplanationLanguage
): string {
  if (language === report.language) {
    return report.confidence.explanation;
  }

  const { level, factors } = report.confidence;
  if (language === 'hi') {
    const levelLabel =
      level === 'HIGH' ? 'उच्च (HIGH)' : level === 'MODERATE' ? 'मध्यम (MODERATE)' : 'कम (LOW)';
    return `विश्वसनीयता स्तर ${levelLabel} है — ${factors.totalApplicableSources} में से ${factors.availableSourcesCount} लागू स्रोतों ने प्रतिक्रिया दी (${factors.independentSourcesCount} स्वतंत्र जांच समूह, ${factors.supportingEvidenceCount} सहायक साक्ष्य)।`;
  }
  if (language === 'hinglish') {
    return `Confidence level ${level} hai — ${factors.totalApplicableSources} me se ${factors.availableSourcesCount} applicable sources ne response diya (${factors.independentSourcesCount} independent inspection groups, ${factors.supportingEvidenceCount} supporting evidence items).`;
  }
  return `Confidence is ${level} — ${factors.availableSourcesCount} of ${factors.totalApplicableSources} applicable source(s) responded across ${factors.independentSourcesCount} independent inspection group(s), backed by ${factors.supportingEvidenceCount} evidence item(s).`;
}

function buildLocalizedNarrative(
  report: AnyDisplayReport,
  language: ExplanationLanguage
): { summary: string; explanation: string } {
  if (language === report.language) {
    return { summary: report.summary, explanation: report.explanation };
  }

  const detectedCount = report.indicators.filter(
    (f) =>
      f.verificationStatus === 'CONFIRMED_THREAT' ||
      f.verificationStatus === 'SUSPICIOUS_INDICATOR'
  ).length;
  const categoriesList =
    report.categories.length > 0 ? report.categories.join(', ') : 'None classified';
  const indicatorNames = report.indicators.map((i) => i.indicator).join('; ');

  if (language === 'hi') {
    const summary =
      detectedCount > 0
        ? `जोखिम स्कोर ${report.riskScore}/100 (${report.riskLevel}) — ${detectedCount} संदिग्ध या पुष्ट संकेत पाए गए (${categoriesList})।`
        : report.verificationStatus === 'INCONCLUSIVE'
          ? `बाहरी सत्यापन स्रोत अनुपलब्ध होने के कारण जांच अनिर्णीत है (${report.riskScore}/100)।`
          : `उपलब्ध जांचों में कोई ज्ञात खतरा नहीं मिला (जोखिम स्कोर ${report.riskScore}/100, ${report.riskLevel})।`;
    const explanation =
      detectedCount > 0
        ? `इस जांच में मुख्य रूप से ${indicatorNames} जैसे संकेत देखे गए। सटीक जोखिम वर्गीकरण और मशीन-पठनीय साक्ष्य अपरिवर्तित हैं।`
        : 'नियम और उपलब्ध थ्रेट-फ़ीड जांच में कोई स्पष्ट धोखाधड़ी संकेत नहीं मिला, फिर भी सावधानी बनाए रखें।';
    return { summary, explanation };
  }

  if (language === 'hinglish') {
    const summary =
      detectedCount > 0
        ? `Risk score ${report.riskScore}/100 (${report.riskLevel}) — ${detectedCount} suspicious ya confirmed signal(s) mile (${categoriesList}).`
        : report.verificationStatus === 'INCONCLUSIVE'
          ? `External sources available na hone ke karan assessment inconclusive raha (${report.riskScore}/100).`
          : `Available checks me koi known threat nahi mila (Risk score ${report.riskScore}/100, ${report.riskLevel}).`;
    const explanation =
      detectedCount > 0
        ? `Is scan me yeh signals detect hue hain: ${indicatorNames}. Threat classification aur machine-readable evidence bilkul unchanged hain.`
        : 'Deterministic rules aur available feeds me koi clear fraud pattern nahi mila, phir bhi caution rakhein.';
    return { summary, explanation };
  }

  const summary =
    detectedCount > 0
      ? `Risk score ${report.riskScore}/100 (${report.riskLevel}) based on ${detectedCount} detected signal(s) across: ${categoriesList}.`
      : report.verificationStatus === 'INCONCLUSIVE'
        ? `Assessment inconclusive (${report.riskScore}/100) due to unavailable verification sources.`
        : `No known threats detected in available checks (Risk score ${report.riskScore}/100, ${report.riskLevel}).`;
  const explanation =
    detectedCount > 0
      ? `Detected signals include: ${indicatorNames}. Machine-readable threat categories and evidence remain unchanged across languages.`
      : 'No explicit phishing, OTP theft, urgency, or suspicious domain patterns were detected.';
  return { summary, explanation };
}

export interface LocalizedReportContent {
  language: ExplanationLanguage;
  summary: string;
  explanation: string;
  confidenceExplanation: string;
  recommendations: string[];
  indicatorExplanations: IndicatorExplanation[];
  translatedFromOriginal: boolean;
}

/**
 * Generates localized human-readable explanations and recommendations without modifying
 * riskScore, riskLevel, categories, verificationStatus, or machine-readable evidence.
 */
export function localizeReportView(
  report: AnyDisplayReport,
  displayLanguage: ExplanationLanguage
): LocalizedReportContent {
  if (displayLanguage === report.language) {
    return {
      language: displayLanguage,
      summary: report.summary,
      explanation: report.explanation,
      confidenceExplanation: report.confidence.explanation,
      recommendations: report.recommendations,
      indicatorExplanations: report.indicatorExplanations,
      translatedFromOriginal: false,
    };
  }

  const categoryById = new Map(report.indicators.map((ind) => [ind.id, ind.category]));
  const narrative = buildLocalizedNarrative(report, displayLanguage);

  const localizedIndicators: IndicatorExplanation[] = report.indicatorExplanations.map((exp) => {
    const category = categoryById.get(exp.indicatorId) ?? 'social_engineering';
    const localizedWhy =
      WHY_SUSPICIOUS_MAP[displayLanguage][category] ?? exp.whySuspicious;

    return {
      ...exp,
      whySuspicious: localizedWhy,
      whatRemainsUncertain:
        displayLanguage === 'hi'
          ? 'बाहरी थ्रेट-फ़ीड डेटा उपलब्ध न होने या सीधे वेबपेज की जांच न किए जाने के कारण आधिकारिक माध्यम से पुष्टि आवश्यक है।'
          : displayLanguage === 'hinglish'
            ? 'Destination webpage crawl nahi kiya gaya hai; kisi bhi action se pehle official source se confirm zaroor karein.'
            : exp.whatRemainsUncertain,
    };
  });

  return {
    language: displayLanguage,
    summary: narrative.summary,
    explanation: narrative.explanation,
    confidenceExplanation: buildLocalizedConfidenceText(report, displayLanguage),
    recommendations: generateLocalizedRecommendations(
      report.categories,
      report.riskLevel,
      report.verificationStatus,
      displayLanguage
    ),
    indicatorExplanations: localizedIndicators,
    translatedFromOriginal: true,
  };
}
