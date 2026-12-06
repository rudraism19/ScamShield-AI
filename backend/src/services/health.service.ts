import type { HealthResponse } from '../types/api.types.js';

export function getApiHealthStatus(): HealthResponse {
  return {
    success: true,
    message: 'ScamShield AI API is running',
  };
}
