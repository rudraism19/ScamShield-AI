import { Router } from 'express';
import healthRouter from './health.routes.js';
import scanRouter from './scan.routes.js';

const apiRouter = Router();

apiRouter.use('/health', healthRouter);
apiRouter.use('/scans', scanRouter);

export default apiRouter;
