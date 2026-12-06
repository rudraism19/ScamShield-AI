import type { Request, Response } from 'express';
import { getApiHealthStatus } from '../services/health.service.js';

export function getHealth(_req: Request, res: Response): void {
  const health = getApiHealthStatus();
  res.status(200).json(health);
}
