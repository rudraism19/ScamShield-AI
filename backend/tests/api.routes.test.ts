import request from 'supertest';
import { describe, expect, it, vi } from 'vitest';

vi.hoisted(() => {
  process.env.GEMINI_API_KEY = '';
  process.env.SAFE_BROWSING_API_KEY = '';
  process.env.VIRUSTOTAL_API_KEY = '';
  process.env.URLHAUS_API_KEY = '';
  process.env.PHISHTANK_API_KEY = '';
});

import { createApp } from '../src/app.js';
import { unifiedReportSchema } from '../src/services/report.service.js';

const app = createApp();

const VALID_PNG_BUFFER = Buffer.from([
  0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
  0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
]);

describe('ScamShield AI Backend HTTP Endpoints (Phase 3 Integration)', () => {
  it('GET /api/health returns exact health payload', async () => {
    const res = await request(app).get('/api/health');
    expect(res.status).toBe(200);
    expect(res.body).toEqual({
      success: true,
      message: 'ScamShield AI API is running',
    });
  });

  it('POST /api/analyze/message returns Zod-validated unified Phase 3 reports and handles Hindi language', async () => {
    const emptyRes = await request(app).post('/api/analyze/message').send({});
    expect(emptyRes.status).toBe(400);
    expect(emptyRes.body.success).toBe(false);
    expect(emptyRes.body.error.code).toBe('VALIDATION_ERROR');

    const phishingRes = await request(app).post('/api/analyze/message').send({
      message:
        'URGENT: Your bank card is locked. Confirm PIN and OTP immediately at http://verify-bank.top/unlock',
      language: 'hi',
    });
    expect(phishingRes.status).toBe(200);
    expect(unifiedReportSchema.safeParse(phishingRes.body).success).toBe(true);
    expect(phishingRes.body.mode).toBe('message');
    expect(phishingRes.body.language).toBe('hi');
    expect(phishingRes.body.riskScore).toBeGreaterThanOrEqual(25);
    expect(phishingRes.body.categories).toContain('OTP theft');
    expect(phishingRes.body.sourceStatuses.gemini.status).toBe('unavailable');
    expect(phishingRes.body.verificationStatus).toBe('SUSPICIOUS_UNVERIFIED');
    expect(phishingRes.body.explanation).toMatch(/[\u0900-\u097F]/); // Contains Devanagari Hindi

    const legitRes = await request(app).post('/api/analyze/message').send({
      message: 'Hi team, moving our sprint retro to Thursday at 2 PM.',
    });
    expect(legitRes.status).toBe(200);
    expect(unifiedReportSchema.safeParse(legitRes.body).success).toBe(true);
    expect(legitRes.body.riskScore).toBe(0);
    expect(legitRes.body.riskLevel).toBe('LOW');
    expect(legitRes.body.verificationStatus).toBe('INCONCLUSIVE');
  });

  it('POST /api/analyze/url enforces SSRF skip on private hosts and reports missing keys honestly', async () => {
    const badRes = await request(app).post('/api/analyze/url').send({ url: 'javascript:alert(1)' });
    expect(badRes.status).toBe(400);
    expect(badRes.body.error.code).toBe('VALIDATION_ERROR');

    const localRes = await request(app)
      .post('/api/analyze/url')
      .send({ url: 'http://127.0.0.1:5000/internal' });
    expect(localRes.status).toBe(200);
    expect(unifiedReportSchema.safeParse(localRes.body).success).toBe(true);
    expect(localRes.body.urlDetails.isPublicRoutable).toBe(false);
    expect(localRes.body.sourceStatuses.safeBrowsing.status).toBe('skipped');
    expect(localRes.body.sourceStatuses.virusTotal.status).toBe('skipped');
    expect(localRes.body.sourceStatuses.urlHaus.status).toBe('skipped');
    expect(localRes.body.sourceStatuses.phishTank.status).toBe('skipped');

    const testUrlRes = await request(app)
      .post('/api/analyze/url')
      .send({ url: 'https://testsafebrowsing.appspot.com/s/phishing.html' });
    expect(testUrlRes.status).toBe(200);
    expect(testUrlRes.body.urlDetails.hostname).toBe('testsafebrowsing.appspot.com');
    expect(testUrlRes.body.sourceStatuses.safeBrowsing.status).toBe('unavailable');
  });

  it('POST /api/analyze/email handles BEC mismatches, unverified auth status, and validation errors', async () => {
    const emptyRes = await request(app).post('/api/analyze/email').send({ sender: 'not-email' });
    expect(emptyRes.status).toBe(400);

    const becRes = await request(app).post('/api/analyze/email').send({
      sender: 'billing@vendor-desk.top',
      displayName: 'PayPal Billing Support',
      replyTo: 'wires@external-collector.xyz',
      subject: 'Urgent wire transfer update',
      body: 'Please update our beneficiary bank account immediately for invoice #4421.',
    });
    expect(becRes.status).toBe(200);
    expect(unifiedReportSchema.safeParse(becRes.body).success).toBe(true);
    expect(becRes.body.emailDetails.displayNameMismatch).toBe(true);
    expect(becRes.body.emailDetails.replyToMismatch).toBe(true);
    expect(becRes.body.emailDetails.authenticationStatus).toBe('unverified_from_pasted_content');
    expect(becRes.body.categories).toContain('Brand impersonation');
  });

  it('POST /api/analyze/image accepts valid PNG, rejects missing/spoofed files, and returns unified report', async () => {
    const missingRes = await request(app).post('/api/analyze/image');
    expect(missingRes.status).toBe(400);

    const spoofedRes = await request(app)
      .post('/api/analyze/image')
      .attach('image', Buffer.from('<svg>not-a-png</svg>'), {
        filename: 'fake.png',
        contentType: 'image/png',
      });
    expect(spoofedRes.status).toBe(400);

    const validRes = await request(app)
      .post('/api/analyze/image')
      .field('consent', 'true')
      .field('context', 'Suspicious bank popup screenshot')
      .attach('image', VALID_PNG_BUFFER, {
        filename: 'popup.png',
        contentType: 'image/png',
      });
    expect(validRes.status).toBe(200);
    expect(unifiedReportSchema.safeParse(validRes.body).success).toBe(true);
    expect(validRes.body.mode).toBe('screenshot');
    expect(validRes.body.sourceStatuses.gemini.status).toBe('unavailable');
    expect(validRes.body.sourceStatuses.virusTotal.status).toBe('not_applicable');
  });

  it('POST /api/analyze/combined orchestrates only applicable modules and rejects empty input', async () => {
    const emptyCombined = await request(app).post('/api/analyze/combined').send({});
    expect(emptyCombined.status).toBe(400);

    // Text-only combined call skips URL reputation APIs (not_applicable)
    const msgOnly = await request(app).post('/api/analyze/combined').send({
      message: 'URGENT: Share your OTP code immediately to stop account freeze.',
    });
    expect(msgOnly.status).toBe(200);
    expect(unifiedReportSchema.safeParse(msgOnly.body).success).toBe(true);
    expect(msgOnly.body.mode).toBe('combined');
    expect(msgOnly.body.sourceStatuses.safeBrowsing.status).toBe('not_applicable');
    expect(msgOnly.body.categories).toContain('OTP theft');
  });

  it('returns 400 INVALID_JSON on malformed JSON and 404 NOT_FOUND on unknown routes', async () => {
    const malformedJson = await request(app)
      .post('/api/analyze/message')
      .set('Content-Type', 'application/json')
      .send('{"message": ');
    expect(malformedJson.status).toBe(400);
    expect(malformedJson.body.error.code).toBe('INVALID_JSON');

    const notFound = await request(app).get('/api/analyze/unknown');
    expect(notFound.status).toBe(404);
    expect(notFound.body.error.code).toBe('NOT_FOUND');
  });
});
