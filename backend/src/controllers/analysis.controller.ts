import type { Request, Response } from 'express';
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
import type { AnalysisReport } from '../types/analysis.types.js';
import type { ApiSuccessResponse } from '../types/api.types.js';

export async function postAnalyzeMessage(req: Request, res: Response): Promise<void> {
  const payload = req.body as MessageAnalysisInput;
  const report = await analyzeMessage(payload);

  const body: ApiSuccessResponse<AnalysisReport> = {
    success: true,
    data: report,
    message: 'Message analysis completed',
  };
  res.status(200).json(body);
}

export async function postAnalyzeUrl(req: Request, res: Response): Promise<void> {
  const payload = req.body as UrlAnalysisInput;
  const report = await analyzeUrl(payload);

  const body: ApiSuccessResponse<AnalysisReport> = {
    success: true,
    data: report,
    message: 'URL analysis completed',
  };
  res.status(200).json(body);
}

export async function postAnalyzeEmail(req: Request, res: Response): Promise<void> {
  const payload = req.body as EmailAnalysisInput;
  const report = await analyzeEmail(payload);

  const body: ApiSuccessResponse<AnalysisReport> = {
    success: true,
    data: report,
    message: 'Email analysis completed',
  };
  res.status(200).json(body);
}

export async function postAnalyzeImage(req: Request, res: Response): Promise<void> {
  const rawContext = typeof req.body?.context === 'string' ? req.body.context.trim() : undefined;
  const rawConsent = req.body?.consent;
  const consent =
    rawConsent === false || rawConsent === 'false'
      ? false
      : true;

  const report = await analyzeScreenshot({
    file: req.file,
    context: rawContext || undefined,
    consent,
  });

  const body: ApiSuccessResponse<AnalysisReport> = {
    success: true,
    data: report,
    message: 'Screenshot analysis completed',
  };
  res.status(200).json(body);
}
