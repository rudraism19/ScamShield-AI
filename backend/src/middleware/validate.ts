import type { NextFunction, Request, Response } from 'express';
import type { ZodTypeAny } from 'zod';
import type { ValidationIssue } from '../types/api.types.js';
import { AppError } from '../utils/AppError.js';

type ValidationTarget = 'body' | 'query' | 'params';

function formatZodIssues(issues: { path: readonly PropertyKey[]; message: string }[]): ValidationIssue[] {
  return issues.map((issue) => ({
    field: issue.path.length > 0 ? issue.path.map(String).join('.') : 'root',
    message: issue.message,
  }));
}

export function validateRequest<T extends ZodTypeAny>(
  schema: T,
  target: ValidationTarget = 'body'
) {
  return (req: Request, _res: Response, next: NextFunction): void => {
    const result = schema.safeParse(req[target]);

    if (!result.success) {
      next(
        new AppError(
          'Request validation failed',
          400,
          'VALIDATION_ERROR',
          formatZodIssues(result.error.issues)
        )
      );
      return;
    }

    req[target] = result.data;
    next();
  };
}
