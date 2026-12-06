import { Router } from 'express';
import { validateScanInput } from '../controllers/scan.controller.js';
import { validateRequest } from '../middleware/validate.js';
import { scanValidationSchema } from '../services/scan.service.js';
import { asyncHandler } from '../utils/asyncHandler.js';

const scanRouter = Router();

scanRouter.post(
  '/validate',
  validateRequest(scanValidationSchema, 'body'),
  asyncHandler(validateScanInput)
);

export default scanRouter;
