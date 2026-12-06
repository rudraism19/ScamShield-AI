import cors from 'cors';
import rateLimit from 'express-rate-limit';
import helmet from 'helmet';
import { allowedCorsOrigins, env } from '../config/env.js';
import type { ApiErrorResponse } from '../types/api.types.js';
import { AppError } from '../utils/AppError.js';

const LOCAL_DEV_ORIGIN_REGEX = /^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/;

export const helmetMiddleware = helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'none'"],
      frameAncestors: ["'none'"],
    },
  },
  crossOriginResourcePolicy: { policy: 'cross-origin' },
  referrerPolicy: { policy: 'no-referrer' },
  hsts: {
    maxAge: 31536000,
    includeSubDomains: true,
  },
});

export function isOriginAllowed(origin: string | undefined): boolean {
  if (!origin) return true;
  const normalized = origin.trim().replace(/\/+$/, '');
  if (allowedCorsOrigins.includes(normalized)) {
    return true;
  }
  if (env.NODE_ENV !== 'production' && LOCAL_DEV_ORIGIN_REGEX.test(normalized)) {
    return true;
  }
  return false;
}

export const corsMiddleware = cors({
  origin(origin, callback) {
    if (isOriginAllowed(origin)) {
      callback(null, true);
      return;
    }

    callback(new AppError('Origin not allowed by CORS policy', 403, 'CORS_FORBIDDEN'));
  },
  methods: ['GET', 'POST', 'OPTIONS'],
  allowedHeaders: ['Content-Type'],
  credentials: false,
  maxAge: 86400,
});

function buildRateLimitResponse(message: string): ApiErrorResponse {
  return {
    success: false,
    error: {
      code: 'RATE_LIMIT_EXCEEDED',
      message,
    },
  };
}

export const apiRateLimiter = rateLimit({
  windowMs: env.RATE_LIMIT_WINDOW_MS,
  limit: env.RATE_LIMIT_MAX_REQUESTS,
  standardHeaders: 'draft-7',
  legacyHeaders: false,
  skip: (req) => req.path === '/health' || req.path === '/health/',
  handler: (_req, res) => {
    res
      .status(429)
      .json(buildRateLimitResponse('Too many requests from this IP. Please try again shortly.'));
  },
});

export const analyzeRateLimiter = rateLimit({
  windowMs: env.RATE_LIMIT_WINDOW_MS,
  limit: env.ANALYZE_RATE_LIMIT_MAX_REQUESTS,
  standardHeaders: 'draft-7',
  legacyHeaders: false,
  handler: (_req, res) => {
    res
      .status(429)
      .json(
        buildRateLimitResponse(
          'Scan rate limit exceeded for this IP. Please wait before running more scans.'
        )
      );
  },
});
