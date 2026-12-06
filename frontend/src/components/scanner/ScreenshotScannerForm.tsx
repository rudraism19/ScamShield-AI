import { useEffect, useRef, useState, type DragEvent, type FormEvent } from 'react';
import { Image, Loader2, Sparkles, Trash2, UploadCloud } from 'lucide-react';
import sampleScreenshotSvg from '@/assets/sample-phishing-screenshot.svg';
import { Button } from '@/components/ui/button';
import { Label } from '@/components/ui/label';
import { Textarea } from '@/components/ui/textarea';
import type { ScreenshotScanInput } from '@/types/scan.types';
import { cn } from '@/utils/cn';
import { formatBytes } from '@/utils/formatters';
import { validateScreenshotFile } from '@/utils/validators';

interface ScreenshotScannerFormProps {
  isSubmitting: boolean;
  onSubmit: (payload: ScreenshotScanInput) => Promise<void>;
}

async function createSamplePngFile(): Promise<File> {
  const response = await fetch(sampleScreenshotSvg);
  const svgText = await response.text();
  const svgBlob = new Blob([svgText], { type: 'image/svg+xml;charset=utf-8' });
  const svgUrl = URL.createObjectURL(svgBlob);

  try {
    const img = new window.Image();
    await new Promise<void>((resolve, reject) => {
      img.onload = () => resolve();
      img.onerror = () => reject(new Error('Failed to render sample screenshot'));
      img.src = svgUrl;
    });

    const canvas = document.createElement('canvas');
    canvas.width = 720;
    canvas.height = 440;
    const ctx = canvas.getContext('2d');
    if (!ctx) throw new Error('Canvas 2D unavailable');
    ctx.drawImage(img, 0, 0);

    const pngBlob = await new Promise<Blob>((resolve, reject) => {
      canvas.toBlob((blob) => {
        if (blob) resolve(blob);
        else reject(new Error('Failed to encode sample PNG'));
      }, 'image/png');
    });

    return new File([pngBlob], 'sample-sms-phishing.png', { type: 'image/png' });
  } finally {
    URL.revokeObjectURL(svgUrl);
  }
}

export function ScreenshotScannerForm({
  isSubmitting,
  onSubmit,
}: ScreenshotScannerFormProps) {
  const fileInputRef = useRef<HTMLInputElement>(null);
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [previewUrl, setPreviewUrl] = useState<string>('');
  const [context, setContext] = useState('');
  const [consentGranted, setConsentGranted] = useState(false);
  const [isDragging, setIsDragging] = useState(false);
  const [errors, setErrors] = useState<Record<string, string>>({});

  useEffect(() => {
    return () => {
      if (previewUrl) {
        URL.revokeObjectURL(previewUrl);
      }
    };
  }, [previewUrl]);

  function applyFile(file: File | null) {
    if (!file) return;

    const fieldErrors = validateScreenshotFile(file);
    if (Object.keys(fieldErrors).length > 0) {
      setErrors(fieldErrors);
      return;
    }

    if (previewUrl) {
      URL.revokeObjectURL(previewUrl);
    }

    const nextPreview = URL.createObjectURL(file);
    setSelectedFile(file);
    setPreviewUrl(nextPreview);
    setErrors((prev) => ({ ...prev, file: '' }));
  }

  function clearFile() {
    if (previewUrl) {
      URL.revokeObjectURL(previewUrl);
    }
    setSelectedFile(null);
    setPreviewUrl('');
    setErrors({});
    if (fileInputRef.current) {
      fileInputRef.current.value = '';
    }
  }

  async function handleLoadSample() {
    try {
      const sampleFile = await createSamplePngFile();
      applyFile(sampleFile);
      setContext('Urgent payroll login SMS popup asking to verify within 2 hours');
      setConsentGranted(true);
      setErrors({});
    } catch {
      setErrors({ file: 'Could not generate sample screenshot preview.' });
    }
  }

  function handleDrop(event: DragEvent<HTMLDivElement>) {
    event.preventDefault();
    setIsDragging(false);
    if (isSubmitting) return;
    const droppedFile = event.dataTransfer.files?.[0] ?? null;
    applyFile(droppedFile);
  }

  async function handleSubmit(event: FormEvent) {
    event.preventDefault();
    const fieldErrors = validateScreenshotFile(selectedFile);
    if (!consentGranted) {
      fieldErrors.consent =
        'Please confirm consent before transmitting this screenshot for AI inspection.';
    }

    if (Object.keys(fieldErrors).length > 0 || !selectedFile) {
      setErrors(fieldErrors);
      return;
    }

    setErrors({});
    await onSubmit({
      mode: 'screenshot',
      file: selectedFile,
      context: context.trim() || undefined,
      consent: true,
    });
  }

  return (
    <form onSubmit={handleSubmit} noValidate className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="text-xs text-slate-400">
          Upload a screenshot of a suspicious popup, DM, QR flyer, or invoice (PNG, JPEG, WEBP up to 10 MB).
        </span>
        <Button
          type="button"
          variant="outline"
          size="sm"
          disabled={isSubmitting}
          onClick={() => void handleLoadSample()}
        >
          <Sparkles className="h-3.5 w-3.5 text-orange-400" />
          Load Sample Screenshot
        </Button>
      </div>

      <div className="space-y-2">
        <Label>
          Screenshot Artifact <span className="text-red-400">*</span>
        </Label>

        <input
          ref={fileInputRef}
          type="file"
          accept=".png,.jpg,.jpeg,.webp,image/png,image/jpeg,image/webp"
          className="hidden"
          disabled={isSubmitting}
          onChange={(e) => applyFile(e.target.files?.[0] ?? null)}
        />

        {!selectedFile ? (
          <div
            role="button"
            tabIndex={0}
            onClick={() => !isSubmitting && fileInputRef.current?.click()}
            onKeyDown={(e) => {
              if ((e.key === 'Enter' || e.key === ' ') && !isSubmitting) {
                e.preventDefault();
                fileInputRef.current?.click();
              }
            }}
            onDragOver={(e) => {
              e.preventDefault();
              setIsDragging(true);
            }}
            onDragLeave={() => setIsDragging(false)}
            onDrop={handleDrop}
            className={cn(
              'flex flex-col items-center justify-center rounded-xl border-2 border-dashed px-6 py-10 text-center transition-colors cursor-pointer',
              isDragging
                ? 'border-cyan-400 bg-cyan-500/10'
                : errors.file
                  ? 'border-red-500/70 bg-red-500/5 hover:border-red-400'
                  : 'border-slate-700/80 bg-navy-950/60 hover:border-cyan-500/60 hover:bg-navy-900/60'
            )}
          >
            <div className="mb-3 rounded-full border border-cyan-500/30 bg-cyan-500/10 p-3 text-cyan-400">
              <UploadCloud className="h-6 w-6" />
            </div>
            <p className="text-sm font-medium text-slate-200">
              Drag &amp; drop a screenshot here, or <span className="text-cyan-400 underline">browse files</span>
            </p>
            <p className="mt-1 text-xs text-slate-500">
              PNG, JPEG, or WEBP • Maximum 10 MB • Processed in memory only
            </p>
          </div>
        ) : (
          <div className="rounded-xl border border-slate-700/80 bg-navy-950/70 p-4">
            <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
              <div className="flex items-center gap-3 min-w-0">
                <img
                  src={previewUrl}
                  alt="Uploaded screenshot preview"
                  className="h-16 w-24 rounded-lg border border-slate-700 object-cover shrink-0 bg-navy-900"
                />
                <div className="min-w-0">
                  <p className="truncate text-sm font-medium text-white">{selectedFile.name}</p>
                  <p className="mt-0.5 font-mono text-xs text-slate-400">
                    {selectedFile.type} • {formatBytes(selectedFile.size)}
                  </p>
                </div>
              </div>
              <Button
                type="button"
                variant="outline"
                size="sm"
                disabled={isSubmitting}
                onClick={clearFile}
              >
                <Trash2 className="h-3.5 w-3.5 text-red-400" />
                Remove
              </Button>
            </div>
          </div>
        )}

        {errors.file && (
          <p role="alert" className="text-xs font-medium text-red-400">
            {errors.file}
          </p>
        )}
      </div>

      <div className="space-y-2">
        <Label htmlFor="screenshot-context">Visual Context Note (Optional)</Label>
        <Textarea
          id="screenshot-context"
          rows={3}
          value={context}
          onChange={(e) => setContext(e.target.value)}
          placeholder="Describe what prompted this popup or screenshot..."
          maxLength={500}
          disabled={isSubmitting}
        />
      </div>

      <div className="space-y-1.5">
        <label
          className={cn(
            'flex items-start gap-2.5 rounded-lg border px-3.5 py-2.5 text-xs text-slate-300 cursor-pointer',
            errors.consent
              ? 'border-red-500/70 bg-red-500/5'
              : 'border-slate-800/80 bg-navy-950/60'
          )}
        >
          <input
            type="checkbox"
            checked={consentGranted}
            onChange={(e) => {
              setConsentGranted(e.target.checked);
              if (errors.consent) setErrors((prev) => ({ ...prev, consent: '' }));
            }}
            disabled={isSubmitting}
            className="mt-0.5 h-4 w-4 rounded border-slate-600 bg-navy-900 accent-cyan-500"
          />
          <span>
            I consent to transmitting this image in-memory to the backend Gemini Vision inspection
            service. Screenshots are never stored permanently or uploaded to VirusTotal.
          </span>
        </label>
        {errors.consent && (
          <p role="alert" className="text-xs font-medium text-red-400">
            {errors.consent}
          </p>
        )}
      </div>

      <div className="flex justify-end pt-1">
        <Button type="submit" size="lg" disabled={isSubmitting}>
          {isSubmitting ? (
            <>
              <Loader2 className="h-4 w-4 animate-spin" />
              Analyzing Screenshot...
            </>
          ) : (
            <>
              <Image className="h-4 w-4" />
              Scan Screenshot
            </>
          )}
        </Button>
      </div>
    </form>
  );
}
