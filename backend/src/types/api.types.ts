export type ScanMode = 'message' | 'url' | 'email' | 'screenshot' | 'combined';

export interface HealthResponse {
  success: true;
  message: string;
}

export interface ApiSuccessResponse<T> {
  success: true;
  data: T;
  message?: string;
}

export interface ValidationIssue {
  field: string;
  message: string;
}

export interface ApiErrorResponse {
  success: false;
  error: {
    code: string;
    message: string;
    details?: ValidationIssue[];
  };
}

export interface ScanValidationReceipt {
  accepted: boolean;
  mode: ScanMode;
  phase: 'phase-1-foundation';
  note: string;
  validatedAt: string;
}
