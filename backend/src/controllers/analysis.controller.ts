import type { Request, Response } from 'express';
import {
  analyzeCombined,
  combinedAnalysisSchema,
} from '../services/combinedAnalysis.service.js';
import {
  analyzeEmail,
  type EmailAnalysisInput,
} from '../services/emailAnalysis.service.js';
import {
  analyzeMessage,
  type MessageAnalysisInput,
} from '../services/messageAnalysis.service.js';
import { analyzeScreenshot } from '../services/screenshotAnalysis.service.js';
import {
  analyzeUrl,
  type UrlAnalysisInput,
} from '../services/urlAnalysis.service.js';
import type { ExplanationLanguage } from '../types/analysis.types.js';
import { AppError } from '../utils/AppError.js';

export async function postAnalyzeMessage(req: Request, res: Response): Promise<void> {
  const payload = req.body as MessageAnalysisInput;
  const report = await analyzeMessage(payload);
  res.status(200).json(report);
}

export async function postAnalyzeUrl(req: Request, res: Response): Promise<void> {
  const payload = req.body as UrlAnalysisInput;
  const report = await analyzeUrl(payload);
  res.status(200).json(report);
}

export async function postAnalyzeEmail(req: Request, res: Response): Promise<void> {
  const payload = req.body as EmailAnalysisInput;
  const report = await analyzeEmail(payload);
  res.status(200).json(report);
}

export async function postAnalyzeImage(req: Request, res: Response): Promise<void> {
  const rawContext = typeof req.body?.context === 'string' ? req.body.context.trim() : undefined;
  const rawConsent = req.body?.consent;
  const consent = rawConsent === false || rawConsent === 'false' ? false : true;
  const language: ExplanationLanguage =
    req.body?.language === 'hi'
      ? 'hi'
      : req.body?.language === 'hinglish'
        ? 'hinglish'
        : 'en';

  const report = await analyzeScreenshot({
    file: req.file,
    context: rawContext || undefined,
    consent,
    language,
  });
  res.status(200).json(report);
}

export async function postAnalyzeCombined(req: Request, res: Response): Promise<void> {
  const rawBody = { ...(req.body ?? {}) } as Record<string, unknown>;

  if (typeof rawBody.email === 'string' && rawBody.email.trim()) {
    try {
      rawBody.email = JSON.parse(rawBody.email);
    } catch {
      throw new AppError('Invalid JSON in combined email field', 400, 'VALIDATION_ERROR', [
        { field: 'email', message: 'Email payload must be valid JSON.' },
      ]);
    }
  }

  if (typeof rawBody.enableVirusTotal === 'string') {
    rawBody.enableVirusTotal = rawBody.enableVirusTotal !== 'false';
  }

  const parsed = combinedAnalysisSchema.safeParse(rawBody);
  if (!parsed.success) {
    throw new AppError(
      'Combined scan validation failed',
      400,
      'VALIDATION_ERROR',
      parsed.error.issues.map((issue) => ({
        field: issue.path.join('.') || 'root',
        message: issue.message,
      }))
    );
  }

  const rawConsent = rawBody.consent;
  const consent = rawConsent === false || rawConsent === 'false' ? false : true;

  const report = await analyzeCombined({
    ...parsed.data,
    file: req.file,
    consent,
  });
  res.status(200).json(report);
}
