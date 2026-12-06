import { Router } from 'express';
import analysisRouter from './analysis.routes.js';
import healthRouter from './health.routes.js';
import scanRouter from './scan.routes.js';

const apiRouter = Router();

apiRouter.use('/health', healthRouter);
apiRouter.use('/scans', scanRouter);
apiRouter.use('/analyze', analysisRouter);

export default apiRouter;
