import dotenv from 'dotenv';
import { z } from 'zod';

dotenv.config();

const DEFAULT_GEMINI_MODEL = 'gemini-3.5-flash-lite';

const envSchema = z.object({
  NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
  PORT: z.coerce.number().int().min(1).max(65535).default(5000),
  CORS_ORIGIN: z.string().default('http://localhost:5173'),
  RATE_LIMIT_WINDOW_MS: z.coerce.number().int().positive().default(15 * 60 * 1000),
  RATE_LIMIT_MAX_REQUESTS: z.coerce.number().int().positive().default(120),
  ANALYZE_RATE_LIMIT_MAX_REQUESTS: z.coerce.number().int().positive().default(45),
  GEMINI_API_KEY: z.string().optional().default(''),
  GEMINI_MODEL: z
    .string()
    .optional()
    .default('')
    .transform((val) => val.trim() || DEFAULT_GEMINI_MODEL),
  GEMINI_TIMEOUT_MS: z.coerce.number().int().positive().default(20000),
  SAFE_BROWSING_API_KEY: z.string().optional().default(''),
  VIRUSTOTAL_API_KEY: z.string().optional().default(''),
  URLHAUS_API_KEY: z.string().optional().default(''),
  PHISHTANK_API_KEY: z.string().optional().default(''),
  EXTERNAL_API_TIMEOUT_MS: z.coerce.number().int().positive().default(10000),
});

const parsedEnv = envSchema.safeParse(process.env);

if (!parsedEnv.success) {
  console.error('Invalid environment configuration:', parsedEnv.error.flatten().fieldErrors);
  process.exit(1);
}

export const env = parsedEnv.data;

export const allowedCorsOrigins = env.CORS_ORIGIN.split(',')
  .map((origin) => origin.trim().replace(/\/+$/, ''))
  .filter(Boolean);
