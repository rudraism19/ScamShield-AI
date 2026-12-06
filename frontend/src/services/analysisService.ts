import { apiRequest } from '@/services/apiClient';
import type {
  AnyScanInput,
  EmailScanInput,
  LiveAnalysisReport,
  MessageScanInput,
  ScreenshotScanInput,
  UrlScanInput,
} from '@/types/scan.types';

interface ApiAnalysisResponse {
  success: true;
  data: LiveAnalysisReport;
  message?: string;
}

export async function analyzeMessageApi(
  input: MessageScanInput
): Promise<LiveAnalysisReport> {
  const response = await apiRequest<ApiAnalysisResponse>('/api/analyze/message', {
    method: 'POST',
    body: JSON.stringify({
      message: input.content,
      channel: input.channel,
    }),
  });
  return response.data;
}

export async function analyzeUrlApi(
  input: UrlScanInput
): Promise<LiveAnalysisReport> {
  const response = await apiRequest<ApiAnalysisResponse>('/api/analyze/url', {
    method: 'POST',
    body: JSON.stringify({
      url: input.url,
      context: input.context,
      enableVirusTotal: input.enableVirusTotal ?? true,
    }),
  });
  return response.data;
}

export async function analyzeEmailApi(
  input: EmailScanInput
): Promise<LiveAnalysisReport> {
  const response = await apiRequest<ApiAnalysisResponse>('/api/analyze/email', {
    method: 'POST',
    body: JSON.stringify(
      input.rawEmail
        ? { rawEmail: input.rawEmail }
        : {
            sender: input.sender,
            displayName: input.displayName,
            replyTo: input.replyTo,
            subject: input.subject,
            body: input.body,
          }
    ),
  });
  return response.data;
}

export async function analyzeScreenshotApi(
  input: ScreenshotScanInput
): Promise<LiveAnalysisReport> {
  const formData = new FormData();
  formData.append('image', input.file);
  formData.append('consent', String(input.consent));
  if (input.context) {
    formData.append('context', input.context);
  }

  const response = await apiRequest<ApiAnalysisResponse>('/api/analyze/image', {
    method: 'POST',
    body: formData,
  });
  return response.data;
}

export async function runLiveAnalysis(
  input: AnyScanInput
): Promise<LiveAnalysisReport> {
  switch (input.mode) {
    case 'message':
      return analyzeMessageApi(input);
    case 'url':
      return analyzeUrlApi(input);
    case 'email':
      return analyzeEmailApi(input);
    case 'screenshot':
      return analyzeScreenshotApi(input);
  }
}
