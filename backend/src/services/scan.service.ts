import { z } from 'zod';
import type { ScanValidationReceipt } from '../types/api.types.js';

const messageScanSchema = z.object({
  mode: z.literal('message'),
  content: z
    .string()
    .trim()
    .min(10, 'Message content must be at least 10 characters long')
    .max(5000, 'Message content cannot exceed 5000 characters'),
  channel: z.string().trim().max(80).optional(),
});

const urlScanSchema = z.object({
  mode: z.literal('url'),
  url: z
    .string()
    .trim()
    .url('Please enter a valid URL including protocol (https://...)')
    .refine(
      (value) => value.startsWith('http://') || value.startsWith('https://'),
      'Only HTTP and HTTPS URLs are supported'
    ),
  context: z.string().trim().max(500).optional(),
});

const emailScanSchema = z.object({
  mode: z.literal('email'),
  sender: z.string().trim().email('Please provide a valid sender email address'),
  subject: z
    .string()
    .trim()
    .min(3, 'Email subject must be at least 3 characters long')
    .max(300, 'Email subject cannot exceed 300 characters'),
  body: z
    .string()
    .trim()
    .min(15, 'Email body must be at least 15 characters long')
    .max(15000, 'Email body cannot exceed 15000 characters'),
});

const screenshotScanSchema = z.object({
  mode: z.literal('screenshot'),
  fileName: z.string().trim().min(1, 'Screenshot file name is required').max(255),
  mimeType: z.enum(['image/png', 'image/jpeg', 'image/jpg', 'image/webp'], {
    errorMap: () => ({ message: 'Supported screenshot formats: PNG, JPG, JPEG, WEBP' }),
  }),
  fileSizeBytes: z
    .number()
    .int()
    .positive('Screenshot file size must be greater than 0')
    .max(10 * 1024 * 1024, 'Screenshot file size cannot exceed 10 MB'),
  context: z.string().trim().max(500).optional(),
});

export const scanValidationSchema = z.discriminatedUnion('mode', [
  messageScanSchema,
  urlScanSchema,
  emailScanSchema,
  screenshotScanSchema,
]);

export type ScanValidationPayload = z.infer<typeof scanValidationSchema>;

export function validateScanPayloadPhase1(
  payload: ScanValidationPayload
): ScanValidationReceipt {
  return {
    accepted: true,
    mode: payload.mode,
    phase: 'phase-1-foundation',
    note: 'Payload validated by ScamShield AI API. Live AI and threat intelligence engines activate in future phases.',
    validatedAt: new Date().toISOString(),
  };
}
