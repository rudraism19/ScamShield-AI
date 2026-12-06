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
import { createPhishTankService } from '../src/services/phishTank.service.js';
import { createSafeBrowsingService } from '../src/services/safeBrowsing.service.js';
import { sanitizeScreenshotFilename } from '../src/services/screenshotAnalysis.service.js';
import { setBoundedCache } from '../src/utils/boundedCache.js';
import { isPrivateOrInternalHostname, parseAndValidateUrl } from '../src/utils/urlValidator.js';

const app = createApp();

const VALID_PNG_BUFFER = Buffer.from([
  0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
  0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
]);

describe('Phase 5 Security Hardening & Edge-Case Regression Suite', () => {
  it('sets defensive Helmet security headers and strips x-powered-by', async () => {
    const res = await request(app).get('/api/health');
    expect(res.status).toBe(200);
    expect(res.headers['x-powered-by']).toBeUndefined();
    expect(res.headers['x-content-type-options']).toBe('nosniff');
    expect(res.headers['referrer-policy']).toBe('no-referrer');
    expect(res.headers['content-security-policy']).toContain("default-src 'none'");
  });

  it('rejects untrusted CORS origins with 403 CORS_FORBIDDEN', async () => {
    const res = await request(app)
      .get('/api/health')
      .set('Origin', 'https://untrusted-attacker.example');

    expect(res.status).toBe(403);
    expect(res.body.success).toBe(false);
    expect(res.body.error.code).toBe('CORS_FORBIDDEN');
  });

  it('blocks cloud metadata endpoints, hex IPv6 loopback mappings, and control-char URLs', () => {
    expect(isPrivateOrInternalHostname('metadata.google.internal')).toBe(true);
    expect(isPrivateOrInternalHostname('169.254.169.254')).toBe(true);
    expect(isPrivateOrInternalHostname('::ffff:7f00:1')).toBe(true);
    expect(isPrivateOrInternalHostname('::ffff:a9fe:a9fe')).toBe(true);

    const parsedMeta = parseAndValidateUrl('http://169.254.169.254/latest/meta-data/');
    expect(parsedMeta.isPublicRoutable).toBe(false);

    expect(() => parseAndValidateUrl('https://example.com/\nX-Injected: true')).toThrow();
  });

  it('enforces payload size limits and input validation bounds across endpoints', async () => {
    const tooLongMessage = await request(app)
      .post('/api/analyze/message')
      .send({ message: 'a'.repeat(5001) });
    expect(tooLongMessage.status).toBe(400);
    expect(tooLongMessage.body.error.code).toBe('VALIDATION_ERROR');

    const tooLongUrl = await request(app)
      .post('/api/analyze/url')
      .send({ url: `https://example.com/${'x'.repeat(2050)}` });
    expect(tooLongUrl.status).toBe(400);
    expect(tooLongUrl.body.error.code).toBe('VALIDATION_ERROR');
  });

  it('rejects spoofed image uploads in /api/analyze/combined and sanitizes screenshot filenames', async () => {
    const spoofedCombined = await request(app)
      .post('/api/analyze/combined')
      .attach('image', Buffer.from('<html>not-an-image</html>'), {
        filename: 'evil.png',
        contentType: 'image/png',
      });
    expect(spoofedCombined.status).toBe(400);
    expect(spoofedCombined.body.error.code).toBe('VALIDATION_ERROR');

    expect(sanitizeScreenshotFilename('../../etc/passwd?bad.png')).toBe('passwd_bad.png');

    const traversalUpload = await request(app)
      .post('/api/analyze/image')
      .attach('image', VALID_PNG_BUFFER, {
        filename: '../../nested/alert screenshot.png',
        contentType: 'image/png',
      });
    expect(traversalUpload.status).toBe(200);
    expect(traversalUpload.body.targetPreview).not.toContain('..');
    expect(traversalUpload.body.targetPreview).toContain('alert_screenshot.png');
  });

  it('disables HTTP redirect following on external threat-feed calls and bounds in-memory caches', async () => {
    const sbFetch = vi.fn(async () => new Response(JSON.stringify({ threats: [] }), { status: 200 }));
    await createSafeBrowsingService({
      apiKey: 'sb-test',
      fetchFn: sbFetch as unknown as typeof fetch,
    }).checkUrl({ normalizedUrl: 'https://example.com', isPublicRoutable: true });

    expect(sbFetch.mock.calls[0]?.[1]?.redirect).toBe('error');

    const ptFetch = vi.fn(async () =>
      new Response(JSON.stringify({ results: { in_database: false } }), { status: 200 })
    );
    await createPhishTankService({
      fetchFn: ptFetch as unknown as typeof fetch,
    }).checkUrl({ normalizedUrl: 'https://example.com', isPublicRoutable: true });

    expect(ptFetch.mock.calls[0]?.[1]?.redirect).toBe('error');

    const cache = new Map<string, number>();
    setBoundedCache(cache, 'a', 1, 2);
    setBoundedCache(cache, 'b', 2, 2);
    setBoundedCache(cache, 'c', 3, 2);
    expect(cache.size).toBe(2);
    expect(cache.has('a')).toBe(false);
    expect(cache.get('c')).toBe(3);
  });
});
