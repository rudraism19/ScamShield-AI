import express from 'express';
import { errorHandler, notFoundHandler } from './middleware/errorHandler.js';
import {
  analyzeRateLimiter,
  apiRateLimiter,
  corsMiddleware,
  helmetMiddleware,
} from './middleware/security.js';
import apiRouter from './routes/index.js';

export function createApp() {
  const app = express();

  app.disable('x-powered-by');
  app.set('trust proxy', 1);

  // Security headers & CORS
  app.use(helmetMiddleware);
  app.use(corsMiddleware);

  // Body parsing with conservative payload guard
  app.use(express.json({ limit: '1mb' }));
  app.use(express.urlencoded({ extended: true, limit: '1mb' }));

  // Rate limiting (stricter limit dedicated to costly /api/analyze endpoints)
  app.use('/api/analyze', analyzeRateLimiter);
  app.use('/api', apiRateLimiter, apiRouter);

  // Centralized 404 & error handling
  app.use(notFoundHandler);
  app.use(errorHandler);

  return app;
}
