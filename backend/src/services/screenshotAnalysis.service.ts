import type {
  AnalysisEvidence,
  AnalysisIndicator,
  AnalysisReport,
} from '../types/analysis.types.js';
import { AppError } from '../utils/AppError.js';
import { formatAnalysisReport } from '../utils/responseFormatter.js';
import { analyzeSocialEngineeringText } from '../utils/socialEngineeringDetector.js';
import { extractUrlsFromText } from '../utils/urlValidator.js';
import { analyzeImageWithGemini } from './gemini.service.js';

export type SupportedScreenshotMime = 'image/png' | 'image/jpeg' | 'image/webp';

function hasValidMagicBytes(buffer: Buffer, mimeType: SupportedScreenshotMime): boolean {
  if (buffer.length < 12) return false;

  if (mimeType === 'image/png') {
    // 89 50 4E 47 0D 0A 1A 0A
    return (
      buffer[0] === 0x89 &&
      buffer[1] === 0x50 &&
      buffer[2] === 0x4e &&
      buffer[3] === 0x47
    );
  }

  if (mimeType === 'image/jpeg') {
    // FF D8 FF
    return buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff;
  }

  if (mimeType === 'image/webp') {
    // "RIFF" .... "WEBP"
    return (
      buffer.subarray(0, 4).toString('ascii') === 'RIFF' &&
      buffer.subarray(8, 12).toString('ascii') === 'WEBP'
    );
  }

  return false;
}

export interface ScreenshotAnalysisInput {
  file?: Express.Multer.File;
  context?: string;
  consent?: boolean;
}

export interface ScreenshotAnalysisDeps {
  analyzeImage?: typeof analyzeImageWithGemini;
}

export async function analyzeScreenshot(
  input: ScreenshotAnalysisInput,
  deps: ScreenshotAnalysisDeps = {}
): Promise<AnalysisReport> {
  const analyzeImage = deps.analyzeImage ?? analyzeImageWithGemini;
  const file = input.file;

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

  const deterministicEvidence: AnalysisEvidence[] = [
    {
      id: 'img-filename',
      label: 'Uploaded Artifact (In-Memory Only)',
      value: `${file.originalname} (${normalizedMime}, ${Math.max(1, Math.round(file.size / 1024))} KB)`,
      source: 'deterministic',
    },
  ];

  if (input.context) {
    deterministicEvidence.push({
      id: 'img-context',
      label: 'Submitted Visual Context',
      value: input.context,
      source: 'deterministic',
    });
  }

  const deterministicIndicators: AnalysisIndicator[] = [];

  // Honor explicit refusal of third-party transmission
  if (input.consent === false) {
    return formatAnalysisReport({
      mode: 'screenshot',
      targetPreview: `${file.originalname} (${Math.max(1, Math.round(file.size / 1024))} KB)`,
      deterministicIndicators: [
        {
          id: 'img-consent-withheld',
          category: 'social_engineering',
          label: 'AI Transmission Consent Withheld',
          severity: 'info',
          status: 'unverified',
          source: 'deterministic',
          detail:
            'Image was validated locally in memory and not transmitted to Gemini Vision because consent was declined.',
        },
      ],
      deterministicEvidence,
      geminiData: null,
      geminiProvider: {
        status: 'skipped',
        model: 'none',
        message: 'User consent was not granted for sending screenshot to AI service.',
      },
      safeBrowsingProvider: {
        status: 'not_applicable',
        threats: [],
        message: 'Safe Browsing does not process private image uploads.',
      },
      virusTotalProvider: {
        status: 'not_applicable',
        message: 'Private screenshots are never uploaded to VirusTotal.',
      },
      extractedText: '',
    });
  }

  const geminiRes = await analyzeImage({
    buffer: file.buffer,
    mimeType: normalizedMime,
    context: input.context,
  });

  const extractedText = geminiRes.data?.extractedText?.trim() ?? '';

  if (extractedText) {
    const textSignals = analyzeSocialEngineeringText(extractedText);
    deterministicIndicators.push(...textSignals.indicators);
    deterministicEvidence.push(...textSignals.evidence);

    const urlsInImage = extractUrlsFromText(extractedText);
    urlsInImage.forEach((url, idx) => {
      deterministicEvidence.push({
        id: `img-extracted-url-${idx + 1}`,
        label: 'URL Extracted from Screenshot',
        value: url,
        source: 'deterministic',
        highlight: true,
      });
    });
  }

  return formatAnalysisReport({
    mode: 'screenshot',
    targetPreview: `${file.originalname} (${Math.max(1, Math.round(file.size / 1024))} KB)`,
    deterministicIndicators,
    deterministicEvidence,
    geminiData: geminiRes.data,
    geminiProvider: geminiRes.provider,
    safeBrowsingProvider: {
      status: 'not_applicable',
      threats: [],
      message: 'Direct image upload inspected without automatic external link crawling.',
    },
    virusTotalProvider: {
      status: 'not_applicable',
      message: 'Private screenshots are never uploaded to VirusTotal.',
    },
    extractedText,
  });
}
