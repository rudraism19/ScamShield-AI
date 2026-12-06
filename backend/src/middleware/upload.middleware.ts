import type { NextFunction, Request, Response } from 'express';
import multer from 'multer';
import { AppError } from '../utils/AppError.js';

export const ALLOWED_IMAGE_MIME_TYPES = new Set([
  'image/png',
  'image/jpeg',
  'image/webp',
]);

export const MAX_IMAGE_BYTES = 10 * 1024 * 1024; // 10 MB

const storage = multer.memoryStorage();

const uploader = multer({
  storage,
  limits: {
    fileSize: MAX_IMAGE_BYTES,
    files: 1,
    fields: 10,
    fieldSize: 200 * 1024,
  },
  fileFilter: (_req, file, cb) => {
    const normalizedMime = file.mimetype.toLowerCase() === 'image/jpg'
      ? 'image/jpeg'
      : file.mimetype.toLowerCase();

    if (!ALLOWED_IMAGE_MIME_TYPES.has(normalizedMime)) {
      cb(
        new AppError(
          'Unsupported image MIME type. Accepted formats: PNG, JPEG, WEBP.',
          400,
          'VALIDATION_ERROR',
          [{ field: 'image', message: 'Accepted image formats are PNG, JPEG, and WEBP.' }]
        )
      );
      return;
    }

    file.mimetype = normalizedMime;
    cb(null, true);
  },
}).fields([
  { name: 'image', maxCount: 1 },
  { name: 'file', maxCount: 1 },
]);

export function uploadScreenshotMiddleware(
  req: Request,
  res: Response,
  next: NextFunction
): void {
  uploader(req, res, (err: unknown) => {
    if (!err) {
      const filesMap = req.files as Record<string, Express.Multer.File[]> | undefined;
      const uploadedFile = filesMap?.image?.[0] ?? filesMap?.file?.[0];
      if (uploadedFile) {
        req.file = uploadedFile;
      }
      next();
      return;
    }

    if (err instanceof AppError) {
      next(err);
      return;
    }

    if (err instanceof multer.MulterError) {
      if (err.code === 'LIMIT_FILE_SIZE') {
        next(
          new AppError('Uploaded screenshot exceeds 10 MB maximum size.', 400, 'VALIDATION_ERROR', [
            { field: 'image', message: 'Image size cannot exceed 10 MB.' },
          ])
        );
        return;
      }

      if (err.code === 'LIMIT_FIELD_VALUE' || err.code === 'LIMIT_FIELD_COUNT' || err.code === 'LIMIT_FILE_COUNT') {
        next(
          new AppError('Multipart upload exceeded allowed field or file limits.', 400, 'VALIDATION_ERROR', [
            { field: 'image', message: 'Reduce text field sizes or attach only one image.' },
          ])
        );
        return;
      }

      next(
        new AppError(err.message || 'Invalid multipart upload.', 400, 'VALIDATION_ERROR', [
          { field: 'image', message: err.message || 'Invalid image upload.' },
        ])
      );
      return;
    }

    next(err);
  });
}

export function uploadOptionalScreenshotMiddleware(
  req: Request,
  res: Response,
  next: NextFunction
): void {
  const contentType = (req.headers['content-type'] ?? '').toLowerCase();
  if (!contentType.includes('multipart/form-data')) {
    next();
    return;
  }
  uploadScreenshotMiddleware(req, res, next);
}
