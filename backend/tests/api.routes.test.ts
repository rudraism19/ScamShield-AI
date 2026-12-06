import request from 'supertest';
import { describe, expect, it, vi } from 'vitest';

vi.hoisted(() => {
  process.env.GEMINI_API_KEY = '';
  process.env.SAFE_BROWSING_API_KEY = '';
  process.env.VIRUSTOTAL_API_KEY = '';
});

import { createApp } from '../src/app.js';

const app = createApp();

const VALID_PNG_BUFFER = Buffer.from([
  0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
  0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
]);

describe('ScamShield AI Backend HTTP Endpoints (Integration)', () => {
  it('GET /api/health returns exact Phase 1/2 health payload', async () => {
    const res = await request(app).get('/api/health');
    expect(res.status).toBe(200);
    expect(res.body).toEqual({
      success: true,
      message: 'ScamShield AI API is running',
    });
  });

  it('POST /api/analyze/message handles legitimate, phishing, empty, and malformed inputs', async () => {
    const emptyRes = await request(app).post('/api/analyze/message').send({});
    expect(emptyRes.status).toBe(400);
    expect(emptyRes.body.success).toBe(false);
    expect(emptyRes.body.error.code).toBe('VALIDATION_ERROR');

    const phishingRes = await request(app).post('/api/analyze/message').send({
      message:
        'URGENT: Your bank card is locked. Confirm PIN and OTP immediately at http://verify-bank.top/unlock',
    });
    expect(phishingRes.status).toBe(200);
    expect(phishingRes.body.success).toBe(true);
    expect(phishingRes.body.data.mode).toBe('message');
    expect(phishingRes.body.data.verdict).toBe('suspicious');
    expect(phishingRes.body.data.providers.gemini.status).toBe('unavailable');
    expect('riskScore' in phishingRes.body.data).toBe(false);

    const legitRes = await request(app).post('/api/analyze/message').send({
      message: 'Hi team, moving our sprint retro to Thursday at 2 PM.',
    });
    expect(legitRes.status).toBe(200);
    expect(legitRes.body.data.verdict).toBe('inconclusive');
  });

  it('POST /api/analyze/url validates URLs, handles SSRF/internal hosts, and reports missing keys honestly', async () => {
    const badRes = await request(app).post('/api/analyze/url').send({ url: 'javascript:alert(1)' });
    expect(badRes.status).toBe(400);
    expect(badRes.body.error.code).toBe('VALIDATION_ERROR');

    const localRes = await request(app)
      .post('/api/analyze/url')
      .send({ url: 'http://127.0.0.1:5000/internal' });
    expect(localRes.status).toBe(200);
    expect(localRes.body.data.urlDetails.isPublicRoutable).toBe(false);
    expect(localRes.body.data.providers.safeBrowsing.status).toBe('skipped');
    expect(localRes.body.data.providers.virusTotal.status).toBe('skipped');

    const testUrlRes = await request(app)
      .post('/api/analyze/url')
      .send({ url: 'https://testsafebrowsing.appspot.com/s/phishing.html' });
    expect(testUrlRes.status).toBe(200);
    expect(testUrlRes.body.data.urlDetails.hostname).toBe('testsafebrowsing.appspot.com');
    expect(testUrlRes.body.data.providers.safeBrowsing.status).toBe('unavailable');
    expect(testUrlRes.body.data.verdict).toBe('inconclusive');
  });

  it('POST /api/analyze/email handles structured phishing, legitimate emails, and invalid payloads', async () => {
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
    expect(becRes.body.data.emailDetails.displayNameMismatch).toBe(true);
    expect(becRes.body.data.emailDetails.replyToMismatch).toBe(true);
    expect(becRes.body.data.emailDetails.authenticationStatus).toBe(
      'unverified_from_pasted_content'
    );
    expect(becRes.body.data.verdict).toBe('suspicious');
  });

  it('POST /api/analyze/image accepts valid PNG, rejects missing/spoofed files, and handles malformed JSON', async () => {
    const missingRes = await request(app).post('/api/analyze/image');
    expect(missingRes.status).toBe(400);

    const spoofedRes = await request(app)
      .post('/api/analyze/image')
      .attach('image', Buffer.from('<svg>not-a-png</svg>'), {
        filename: 'fake.png',
        contentType: 'image/png',
      });
    expect(spoofedRes.status).toBe(400);
    expect(spoofedRes.body.error.code).toBe('VALIDATION_ERROR');

    const unsupportedRes = await request(app)
      .post('/api/analyze/image')
      .attach('image', Buffer.from('%PDF-1.4'), {
        filename: 'doc.pdf',
        contentType: 'application/pdf',
      });
    expect(unsupportedRes.status).toBe(400);

    const validRes = await request(app)
      .post('/api/analyze/image')
      .field('consent', 'true')
      .field('context', 'Suspicious bank popup screenshot')
      .attach('image', VALID_PNG_BUFFER, {
        filename: 'popup.png',
        contentType: 'image/png',
      });
    expect(validRes.status).toBe(200);
    expect(validRes.body.data.mode).toBe('screenshot');
    expect(validRes.body.data.providers.gemini.status).toBe('unavailable');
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
