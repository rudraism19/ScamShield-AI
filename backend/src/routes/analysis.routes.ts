import { Router } from 'express';
import {
  postAnalyzeCombined,
  postAnalyzeEmail,
  postAnalyzeImage,
  postAnalyzeMessage,
  postAnalyzeUrl,
} from '../controllers/analysis.controller.js';
import {
  uploadOptionalScreenshotMiddleware,
  uploadScreenshotMiddleware,
} from '../middleware/upload.middleware.js';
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

analysisRouter.post(
  '/combined',
  uploadOptionalScreenshotMiddleware,
  asyncHandler(postAnalyzeCombined)
);

export default analysisRouter;
