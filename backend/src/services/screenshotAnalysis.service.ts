import path from 'node:path';
import type {
  ExplanationLanguage,
  UnifiedRiskReport,
} from '../types/analysis.types.js';
import { AppError } from '../utils/AppError.js';
import { analyzeSocialEngineeringText } from '../utils/socialEngineeringDetector.js';
import {
  extractUrlsFromText,
  inspectUrlCharacteristics,
  parseAndValidateUrl,
} from '../utils/urlValidator.js';
import {
  aggregateEvidence,
  type DeterministicEvidenceInput,
  type DeterministicFindingInput,
} from './evidence.service.js';
import { analyzeImageWithGemini } from './gemini.service.js';
import { buildUnifiedRiskReport } from './report.service.js';

export type SupportedScreenshotMime = 'image/png' | 'image/jpeg' | 'image/webp';

function hasValidMagicBytes(buffer: Buffer, mimeType: SupportedScreenshotMime): boolean {
  if (buffer.length < 12) return false;

  if (mimeType === 'image/png') {
    return (
      buffer[0] === 0x89 &&
      buffer[1] === 0x50 &&
      buffer[2] === 0x4e &&
      buffer[3] === 0x47
    );
  }

  if (mimeType === 'image/jpeg') {
    return buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff;
  }

  if (mimeType === 'image/webp') {
    return (
      buffer.subarray(0, 4).toString('ascii') === 'RIFF' &&
      buffer.subarray(8, 12).toString('ascii') === 'WEBP'
    );
  }

  return false;
}

export function sanitizeScreenshotFilename(rawName: string): string {
  const base = path.basename(rawName || 'screenshot.png');
  const cleaned = base.replace(/[^a-zA-Z0-9._-]/g, '_').slice(0, 80);
  return cleaned || 'screenshot.png';
}

export function validateUploadedScreenshot(file?: Express.Multer.File): {
  file: Express.Multer.File;
  normalizedMime: SupportedScreenshotMime;
  safeFilename: string;
} {
  if (!file) {
    throw new AppError('Screenshot image file is required.', 400, 'VALIDATION_ERROR', [
      { field: 'image', message: 'Please upload a PNG, JPEG, or WEBP image.' },
    ]);
  }

  if (file.size <= 0 || file.buffer.length === 0) {
    throw new AppError('Uploaded screenshot file is empty.', 400, 'VALIDATION_ERROR', [
      { field: 'image', message: 'Uploaded file contains no image data.' },
    ]);
  }

  const normalizedMime = (
    file.mimetype.toLowerCase() === 'image/jpg'
      ? 'image/jpeg'
      : file.mimetype.toLowerCase()
  ) as SupportedScreenshotMime;

  if (
    normalizedMime !== 'image/png' &&
    normalizedMime !== 'image/jpeg' &&
    normalizedMime !== 'image/webp'
  ) {
    throw new AppError('Unsupported screenshot format.', 400, 'VALIDATION_ERROR', [
      { field: 'image', message: 'Supported formats: PNG, JPEG, WEBP.' },
    ]);
  }

  if (!hasValidMagicBytes(file.buffer, normalizedMime)) {
    throw new AppError(
      'Uploaded file header does not match its declared image MIME type.',
      400,
      'VALIDATION_ERROR',
      [{ field: 'image', message: 'Invalid or corrupted PNG, JPEG, or WEBP image file.' }]
    );
  }

  return {
    file,
    normalizedMime,
    safeFilename: sanitizeScreenshotFilename(file.originalname),
  };
}

export interface ScreenshotAnalysisInput {
  file?: Express.Multer.File;
  context?: string;
  consent?: boolean;
  language?: ExplanationLanguage;
}

export interface ScreenshotAnalysisDeps {
  analyzeImage?: typeof analyzeImageWithGemini;
}

export async function analyzeScreenshot(
  input: ScreenshotAnalysisInput,
  deps: ScreenshotAnalysisDeps = {}
): Promise<UnifiedRiskReport> {
  const analyzeImage = deps.analyzeImage ?? analyzeImageWithGemini;
  const language = input.language ?? 'en';
  const { file, normalizedMime, safeFilename } = validateUploadedScreenshot(input.file);

  const deterministicEvidence: DeterministicEvidenceInput[] = [
    {
      id: 'img-filename',
      label: 'Uploaded Artifact (In-Memory Only)',
      value: `${safeFilename} (${normalizedMime}, ${Math.max(1, Math.round(file.size / 1024))} KB)`,
    },
  ];

  if (input.context) {
    deterministicEvidence.push({
      id: 'img-context',
      label: 'Submitted Visual Context',
      value: input.context,
    });
  }

  const targetPreview = `${safeFilename} (${Math.max(1, Math.round(file.size / 1024))} KB)`;

  if (input.consent === false) {
    const aggregated = aggregateEvidence({
      mode: 'screenshot',
      deterministicFindings: [
        {
          id: 'img-consent-withheld',
          category: 'social_engineering',
          label: 'AI Transmission Consent Withheld',
          severity: 'info',
          status: 'unverified',
          detail:
            'Image was validated locally in memory and not transmitted to Gemini Vision because consent was declined.',
          whereAppeared: 'Screenshot upload consent check',
        },
      ],
      deterministicEvidence,
      geminiData: null,
      geminiProvider: {
        status: 'skipped',
        model: 'none',
        message: 'User consent was not granted for sending screenshot to AI service.',
      },
      safeBrowsing: {
        status: 'not_applicable',
        threats: [],
        message: 'Safe Browsing does not process private image uploads.',
      },
      virusTotal: {
        status: 'not_applicable',
        message: 'Private screenshots are never uploaded to VirusTotal.',
      },
      urlHaus: {
        status: 'not_applicable',
        threats: [],
        message: 'URLhaus does not process private image uploads.',
      },
      phishTank: {
        status: 'not_applicable',
        threats: [],
        message: 'PhishTank does not process private image uploads.',
      },
    });

    return buildUnifiedRiskReport({
      mode: 'screenshot',
      language,
      targetPreview,
      aggregated,
      geminiData: null,
      extractedText: '',
    });
  }

  const geminiRes = await analyzeImage({
    buffer: file.buffer,
    mimeType: normalizedMime,
    context: input.context,
    language,
  });

  const extractedText = geminiRes.data?.extractedText?.trim() ?? '';
  const deterministicFindings: DeterministicFindingInput[] = [];

  if (extractedText) {
    const textSignals = analyzeSocialEngineeringText(extractedText);
    textSignals.indicators.forEach((ind, idx) => {
      deterministicFindings.push({
        id: ind.id,
        category: ind.category,
        label: ind.label,
        severity: ind.severity,
        status: ind.status,
        detail: ind.detail,
        supportingEvidence: textSignals.evidence[idx]?.value
          ? [textSignals.evidence[idx].value]
          : [],
        whereAppeared: 'OCR text extracted from screenshot',
      });
    });

    textSignals.evidence.forEach((ev) => {
      deterministicEvidence.push({
        id: ev.id,
        label: ev.label,
        value: ev.value,
        highlight: ev.highlight,
      });
    });

    const urlsInImage = extractUrlsFromText(extractedText);
    urlsInImage.forEach((url, idx) => {
      deterministicEvidence.push({
        id: `img-extracted-url-${idx + 1}`,
        label: 'URL Extracted from Screenshot',
        value: url,
        highlight: true,
      });
      const parsed = parseAndValidateUrl(url);
      const urlInspection = inspectUrlCharacteristics(parsed);
      urlInspection.indicators.forEach((uInd) => {
        if (uInd.status === 'detected') {
          deterministicFindings.push({
            id: `img-url-${idx + 1}-${uInd.id}`,
            category: uInd.category,
            label: uInd.label,
            severity: uInd.severity,
            status: uInd.status,
            detail: uInd.detail,
            supportingEvidence: [url],
            whereAppeared: `URL visible inside screenshot (${parsed.hostname})`,
          });
        }
      });
    });
  }

  const aggregated = aggregateEvidence({
    mode: 'screenshot',
    deterministicFindings,
    deterministicEvidence,
    geminiData: geminiRes.data,
    geminiProvider: geminiRes.provider,
    safeBrowsing: {
      status: 'not_applicable',
      threats: [],
      message: 'Direct image upload inspected without automatic external link crawling.',
    },
    virusTotal: {
      status: 'not_applicable',
      message: 'Private screenshots are never uploaded to VirusTotal.',
    },
    urlHaus: {
      status: 'not_applicable',
      threats: [],
      message: 'Private screenshots are never uploaded to URLhaus.',
    },
    phishTank: {
      status: 'not_applicable',
      threats: [],
      message: 'Private screenshots are never uploaded to PhishTank.',
    },
  });

  return buildUnifiedRiskReport({
    mode: 'screenshot',
    language,
    targetPreview,
    aggregated,
    geminiData: geminiRes.data,
    extractedText,
  });
}
