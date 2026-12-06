import { Router } from 'express';
import {
  postAnalyzeEmail,
  postAnalyzeImage,
  postAnalyzeMessage,
  postAnalyzeUrl,
} from '../controllers/analysis.controller.js';
import { uploadScreenshotMiddleware } from '../middleware/upload.middleware.js';
import { validateRequest } from '../middleware/validate.js';
import { emailAnalysisSchema } from '../services/emailAnalysis.service.js';
import { messageAnalysisSchema } from '../services/messageAnalysis.service.js';
import { urlAnalysisSchema } from '../services/urlAnalysis.service.js';
import { asyncHandler } from '../utils/asyncHandler.js';

const analysisRouter = Router();

analysisRouter.post(
  '/message',
  validateRequest(messageAnalysisSchema, 'body'),
  asyncHandler(postAnalyzeMessage)
);

analysisRouter.post(
  '/url',
  validateRequest(urlAnalysisSchema, 'body'),
  asyncHandler(postAnalyzeUrl)
);

analysisRouter.post(
  '/email',
  validateRequest(emailAnalysisSchema, 'body'),
  asyncHandler(postAnalyzeEmail)
);

analysisRouter.post(
  '/image',
  uploadScreenshotMiddleware,
  asyncHandler(postAnalyzeImage)
);

export default analysisRouter;
