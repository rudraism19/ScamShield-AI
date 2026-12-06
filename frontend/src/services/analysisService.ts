import { apiRequest } from '@/services/apiClient';
import type {
  AnyScanInput,
  CombinedScanInput,
  EmailScanInput,
  LiveAnalysisReport,
  MessageScanInput,
  ScreenshotScanInput,
  UrlScanInput,
} from '@/types/scan.types';

export async function analyzeMessageApi(
  input: MessageScanInput
): Promise<LiveAnalysisReport> {
  return apiRequest<LiveAnalysisReport>('/api/analyze/message', {
    method: 'POST',
    body: JSON.stringify({
      message: input.content,
      channel: input.channel,
      language: input.language ?? 'en',
    }),
  });
}

export async function analyzeUrlApi(
  input: UrlScanInput
): Promise<LiveAnalysisReport> {
  return apiRequest<LiveAnalysisReport>('/api/analyze/url', {
    method: 'POST',
    body: JSON.stringify({
      url: input.url,
      context: input.context,
      enableVirusTotal: input.enableVirusTotal ?? true,
      language: input.language ?? 'en',
    }),
  });
}

export async function analyzeEmailApi(
  input: EmailScanInput
): Promise<LiveAnalysisReport> {
  return apiRequest<LiveAnalysisReport>('/api/analyze/email', {
    method: 'POST',
    body: JSON.stringify(
      input.rawEmail
        ? { rawEmail: input.rawEmail, language: input.language ?? 'en' }
        : {
            sender: input.sender,
            displayName: input.displayName,
            replyTo: input.replyTo,
            subject: input.subject,
            body: input.body,
            language: input.language ?? 'en',
          }
    ),
  });
}

export async function analyzeScreenshotApi(
  input: ScreenshotScanInput
): Promise<LiveAnalysisReport> {
  const formData = new FormData();
  formData.append('image', input.file);
  formData.append('consent', String(input.consent));
  formData.append('language', input.language ?? 'en');
  if (input.context) {
    formData.append('context', input.context);
  }

  return apiRequest<LiveAnalysisReport>('/api/analyze/image', {
    method: 'POST',
    body: formData,
  });
}

export async function analyzeCombinedApi(
  input: CombinedScanInput
): Promise<LiveAnalysisReport> {
  if (input.file) {
    const formData = new FormData();
    formData.append('image', input.file);
    formData.append('consent', String(input.consent ?? true));
    formData.append('language', input.language ?? 'en');
    formData.append('enableVirusTotal', String(input.enableVirusTotal ?? true));
    if (input.message) formData.append('message', input.message);
    if (input.url) formData.append('url', input.url);
    if (input.email) formData.append('email', JSON.stringify(input.email));

    return apiRequest<LiveAnalysisReport>('/api/analyze/combined', {
      method: 'POST',
      body: formData,
    });
  }

  return apiRequest<LiveAnalysisReport>('/api/analyze/combined', {
    method: 'POST',
    body: JSON.stringify({
      message: input.message || undefined,
      url: input.url || undefined,
      email: input.email,
      enableVirusTotal: input.enableVirusTotal ?? true,
      language: input.language ?? 'en',
    }),
  });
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
    case 'combined':
      return analyzeCombinedApi(input);
  }
}
