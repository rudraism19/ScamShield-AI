import type {
  ExplanationLanguage,
  GeminiStructuredOutput,
  RiskLevel,
  ThreatCategory,
  VerificationStatus,
} from '../types/analysis.types.js';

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

export function generateRecommendations(params: {
  categories: ThreatCategory[];
  riskLevel: RiskLevel;
  verificationStatus: VerificationStatus;
  geminiData: GeminiStructuredOutput | null;
  language: ExplanationLanguage;
}): string[] {
  const { categories, riskLevel, verificationStatus, language } = params;
  const pack =
    language === 'hi' ? ACTIONS_HI : language === 'hinglish' ? ACTIONS_HINGLISH : ACTIONS_EN;
  const recommendations = new Set<string>();

  const hasCategory = (cat: ThreatCategory) => categories.includes(cat);

  if (hasCategory('Phishing')) {
    pack.phishing.forEach((r) => recommendations.add(r));
  }
  if (hasCategory('OTP theft')) {
    pack.otpTheft.forEach((r) => recommendations.add(r));
  }
  if (hasCategory('Credential harvesting') || hasCategory('Identity theft')) {
    pack.credentialHarvesting.forEach((r) => recommendations.add(r));
  }
  if (
    hasCategory('Financial fraud') ||
    hasCategory('Advance-fee fraud') ||
    hasCategory('Lottery scams') ||
    hasCategory('Investment fraud indicators')
  ) {
    pack.financialFraud.forEach((r) => recommendations.add(r));
  }
  if (hasCategory('Fake job offers')) {
    pack.fakeJob.forEach((r) => recommendations.add(r));
  }
  if (hasCategory('Malware distribution')) {
    pack.malware.forEach((r) => recommendations.add(r));
  }
  if (hasCategory('Brand impersonation')) {
    pack.brandImpersonation.forEach((r) => recommendations.add(r));
  }

  // Fallback for suspicious unclassified or social engineering
  if (recommendations.size === 0 && (riskLevel !== 'LOW' || categories.length > 0)) {
    pack.phishing.forEach((r) => recommendations.add(r));
    pack.inconclusive.forEach((r) => recommendations.add(r));
  }

  if (recommendations.size === 0 && verificationStatus === 'INCONCLUSIVE') {
    pack.inconclusive.forEach((r) => recommendations.add(r));
  }

  if (recommendations.size === 0) {
    pack.lowRisk.forEach((r) => recommendations.add(r));
  }

  return Array.from(recommendations).slice(0, 12);
}
