import type { Request, Response } from 'express';
import {
  validateScanPayloadPhase1,
  type ScanValidationPayload,
} from '../services/scan.service.js';
import type { ApiSuccessResponse, ScanValidationReceipt } from '../types/api.types.js';

export function validateScanInput(req: Request, res: Response): void {
  const payload = req.body as ScanValidationPayload;
  const receipt = validateScanPayloadPhase1(payload);

  const response: ApiSuccessResponse<ScanValidationReceipt> = {
    success: true,
    data: receipt,
    message: 'Scan input validated successfully',
  };

  res.status(200).json(response);
}
