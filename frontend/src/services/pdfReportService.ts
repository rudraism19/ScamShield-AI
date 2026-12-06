import { jsPDF } from 'jspdf';
import type {
  AnyDisplayReport,
  ExplanationLanguage,
  RiskLevel,
} from '@/types/scan.types';
import { formatDateTime } from '@/utils/formatters';
import { formatLanguageLabel, localizeReportView } from '@/utils/localization';

const RISK_COLORS: Record<RiskLevel, [number, number, number]> = {
  LOW: [16, 185, 129],
  MODERATE: [245, 158, 11],
  HIGH: [249, 115, 22],
  CRITICAL: [239, 68, 68],
};

const SOURCE_LABELS: Record<string, string> = {
  deterministic: 'Deterministic Rules',
  gemini: 'Google Gemini AI',
  safeBrowsing: 'Google Safe Browsing v5',
  virusTotal: 'VirusTotal v3',
  urlHaus: 'URLhaus',
  phishTank: 'PhishTank',
};

function normalizePdfPunctuation(text: string): string {
  return text
    .replace(/\u2022/g, '-')
    .replace(/[\u2013\u2014]/g, '--')
    .replace(/[\u2018\u2019]/g, "'")
    .replace(/[\u201C\u201D]/g, '"')
    .replace(/\u20B9/g, 'Rs.')
    .replace(/\u00A0/g, ' ');
}

function hasNonLatin1Characters(text: string): boolean {
  return /[^\u0000-\u00FF]/.test(normalizePdfPunctuation(text));
}

function getReportTargetText(report: AnyDisplayReport): string {
  if ('redactedTargetLabel' in report) {
    return report.redactedTargetLabel;
  }
  // Never emit excessively long raw user text in PDF metadata line if huge
  return report.targetPreview.length > 180
    ? `${report.targetPreview.slice(0, 177)}...`
    : report.targetPreview;
}

function renderUnicodeImageBlock(
  text: string,
  widthMm: number,
  fontSizePt: number,
  colorHex: string,
  bold = false
): { dataUrl: string; heightMm: number } | null {
  try {
    if (typeof document === 'undefined') return null;
    const canvas = document.createElement('canvas');
    const ctx = canvas.getContext('2d');
    if (!ctx) return null;

    const pxPerMm = 5; // Crisp print readability while keeping PDF output compact
    const widthPx = Math.max(200, Math.round(widthMm * pxPerMm));
    const fontPx = Math.round(fontSizePt * 1.85);
    const lineHeightPx = Math.round(fontPx * 1.42);
    const fontFamily =
      '"Nirmala UI", "Noto Sans Devanagari", "Kohinoor Devanagari", system-ui, sans-serif';

    ctx.font = `${bold ? '600' : '400'} ${fontPx}px ${fontFamily}`;

    const words = text.split(/\s+/);
    const lines: string[] = [];
    let currentLine = '';

    for (const word of words) {
      const candidate = currentLine ? `${currentLine} ${word}` : word;
      if (ctx.measureText(candidate).width <= widthPx - 8) {
        currentLine = candidate;
      } else {
        if (currentLine) lines.push(currentLine);
        currentLine = word;
      }
    }
    if (currentLine) lines.push(currentLine);

    if (lines.length === 0) lines.push(' ');

    const heightPx = lines.length * lineHeightPx + 8;
    canvas.width = widthPx;
    canvas.height = heightPx;

    ctx.fillStyle = '#ffffff';
    ctx.fillRect(0, 0, widthPx, heightPx);
    ctx.font = `${bold ? '600' : '400'} ${fontPx}px ${fontFamily}`;
    ctx.fillStyle = colorHex;
    ctx.textBaseline = 'top';

    lines.forEach((line, idx) => {
      ctx.fillText(line, 2, 3 + idx * lineHeightPx);
    });

    return {
      dataUrl: canvas.toDataURL('image/jpeg', 0.85),
      heightMm: heightPx / pxPerMm,
    };
  } catch {
    return null;
  }
}

function toHeadlessSafeLatinText(text: string): string {
  // Normalize typography cleanly and fall back gracefully if headless Node lacks Canvas 2D
  return normalizePdfPunctuation(text).replace(/[^\u0000-\u00FF]+/g, '[non-Latin script]');
}

export interface BuiltPdfReport {
  doc: jsPDF;
  filename: string;
  usedUnicodeRaster: boolean;
}

export function buildPdfReportDocument(
  report: AnyDisplayReport,
  languageOverride?: ExplanationLanguage
): BuiltPdfReport {
  const activeLanguage = languageOverride ?? report.language;
  const localized = localizeReportView(report, activeLanguage);

  const doc = new jsPDF({
    orientation: 'portrait',
    unit: 'mm',
    format: 'a4',
    compress: true,
  });

  const pageWidth = doc.internal.pageSize.getWidth();
  const pageHeight = doc.internal.pageSize.getHeight();
  const marginX = 14;
  const contentWidth = pageWidth - marginX * 2;
  let y = 0;
  let usedUnicodeRaster = false;

  const ensureSpace = (neededMm: number) => {
    if (y + neededMm > pageHeight - 16) {
      doc.addPage();
      y = 16;
    }
  };

  const drawWrappedText = (
    text: string,
    x: number,
    maxWidth: number,
    options?: { fontSize?: number; color?: [number, number, number]; hex?: string; bold?: boolean }
  ) => {
    const fontSize = options?.fontSize ?? 9.5;
    const color = options?.color ?? [30, 41, 59];
    const hex = options?.hex ?? '#1e293b';
    const bold = options?.bold ?? false;

    const normalizedInput = normalizePdfPunctuation(text);
    let printable = normalizedInput;

    if (hasNonLatin1Characters(normalizedInput)) {
      const rendered = renderUnicodeImageBlock(normalizedInput, maxWidth, fontSize, hex, bold);
      if (rendered) {
        usedUnicodeRaster = true;
        ensureSpace(rendered.heightMm + 2);
        doc.addImage(rendered.dataUrl, 'JPEG', x, y - 2.5, maxWidth, rendered.heightMm);
        y += rendered.heightMm + 1.5;
        return;
      }
      printable = toHeadlessSafeLatinText(normalizedInput);
    }

    doc.setFont('helvetica', bold ? 'bold' : 'normal');
    doc.setFontSize(fontSize);
    doc.setTextColor(color[0], color[1], color[2]);

    const lines = doc.splitTextToSize(printable, maxWidth) as string[];
    const lineHeight = fontSize * 0.45;
    ensureSpace(lines.length * lineHeight + 2);
    doc.text(lines, x, y);
    y += lines.length * lineHeight + 1.5;
  };

  const drawSectionHeading = (title: string) => {
    ensureSpace(12);
    y += 2;
    doc.setFillColor(241, 245, 249);
    doc.roundedRect(marginX, y - 4.5, contentWidth, 7, 1.5, 1.5, 'F');
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(10.5);
    doc.setTextColor(15, 23, 42);
    doc.text(title.toUpperCase(), marginX + 2.5, y);
    y += 6.5;
  };

  // --- Top Brand Banner ---
  doc.setFillColor(8, 16, 32);
  doc.rect(0, 0, pageWidth, 27, 'F');
  doc.setDrawColor(6, 182, 212);
  doc.setLineWidth(0.8);
  doc.line(0, 27, pageWidth, 27);

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(17);
  doc.setTextColor(255, 255, 255);
  doc.text('ScamShield AI', marginX, 11.5);

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9);
  doc.setTextColor(34, 211, 238);
  doc.text('Detect. Understand. Protect.', marginX, 17);

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(9.5);
  doc.setTextColor(226, 232, 240);
  doc.text('DIGITAL THREAT SECURITY REPORT', pageWidth - marginX, 11.5, { align: 'right' });

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(8.5);
  doc.setTextColor(148, 163, 184);
  doc.text(`Scan ID: ${report.scanId}`, pageWidth - marginX, 17, { align: 'right' });

  y = 35;

  // --- Metadata Bar ---
  doc.setDrawColor(203, 213, 225);
  doc.setFillColor(248, 250, 252);
  doc.roundedRect(marginX, y - 4, contentWidth, 16, 2, 2, 'FD');

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(8.5);
  doc.setTextColor(71, 85, 105);
  doc.text(`Timestamp: ${formatDateTime(report.analyzedAt)}`, marginX + 3, y + 1);
  doc.text(`Scan Type: ${report.mode.toUpperCase()}`, marginX + 78, y + 1);
  doc.text(
    `Report Language: ${toHeadlessSafeLatinText(formatLanguageLabel(activeLanguage))}`,
    marginX + 126,
    y + 1
  );

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(8);
  doc.setTextColor(51, 65, 85);
  const safeTarget = toHeadlessSafeLatinText(getReportTargetText(report));
  doc.text(`Target Summary: ${safeTarget.slice(0, 95)}`, marginX + 3, y + 7.5);
  y += 18;

  // --- Risk Score, Classification, Verification Status & Confidence ---
  const [rcR, rcG, rcB] = RISK_COLORS[report.riskLevel];
  doc.setDrawColor(rcR, rcG, rcB);
  doc.setLineWidth(0.5);
  doc.roundedRect(marginX, y - 2, contentWidth, 24, 2, 2, 'S');

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(20);
  doc.setTextColor(rcR, rcG, rcB);
  doc.text(`${report.riskScore} / 100`, marginX + 4, y + 7.5);

  doc.setFontSize(9.5);
  doc.text(`${report.riskLevel} RISK`, marginX + 4, y + 13.5);

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(7.5);
  doc.setTextColor(100, 116, 139);
  doc.text('Signal score (not probability of fraud)', marginX + 4, y + 18.5);

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(9);
  doc.setTextColor(15, 23, 42);
  doc.text(`Verification Status: ${report.verificationStatus}`, marginX + 68, y + 5.5);
  doc.text(`Confidence: ${report.confidence.level}`, marginX + 68, y + 11.5);

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(8.5);
  doc.setTextColor(51, 65, 85);
  const categoriesLabel =
    report.categories.length > 0 ? report.categories.join(', ') : 'None classified';
  const catLines = doc.splitTextToSize(`Threat Categories: ${categoriesLabel}`, contentWidth - 72) as string[];
  doc.text(catLines.slice(0, 2), marginX + 68, y + 17);

  y += 28;

  // --- Confidence Assessment ---
  drawSectionHeading('Confidence Assessment');
  drawWrappedText(localized.confidenceExplanation, marginX, contentWidth, {
    fontSize: 9,
  });

  // --- Explanation & Narrative ---
  drawSectionHeading('Explanation & Assessment Narrative');
  drawWrappedText(localized.summary, marginX, contentWidth, {
    fontSize: 9.5,
    bold: true,
    color: [15, 23, 42],
    hex: '#0f172a',
  });
  drawWrappedText(localized.explanation, marginX, contentWidth, {
    fontSize: 9,
  });

  // --- Score Breakdown ---
  if (report.scoreBreakdown.length > 0) {
    drawSectionHeading('Deterministic Score Breakdown');
    for (const item of report.scoreBreakdown) {
      drawWrappedText(
        `• ${item.label}: +${item.points} / ${item.maxWeight} max (${item.matchedIndicators.join(', ')})`,
        marginX + 1.5,
        contentWidth - 3,
        { fontSize: 8.8 }
      );
    }
  }

  // --- Indicators & Evidence ---
  drawSectionHeading(`Suspicious Indicators & Evidence (${report.indicators.length})`);
  if (report.indicators.length === 0) {
    drawWrappedText('No suspicious indicators or confirmed threats detected.', marginX, contentWidth, {
      fontSize: 9,
    });
  } else {
    for (const ind of report.indicators) {
      drawWrappedText(
        `[${ind.verificationStatus} • ${ind.severity.toUpperCase()}] ${ind.indicator}: ${ind.description}`,
        marginX + 1.5,
        contentWidth - 3,
        { fontSize: 8.8 }
      );
    }
  }

  if (report.evidence.length > 0) {
    ensureSpace(8);
    drawWrappedText('Recorded Evidence Artifacts:', marginX, contentWidth, {
      fontSize: 9,
      bold: true,
    });
    for (const ev of report.evidence.slice(0, 10)) {
      drawWrappedText(
        `• [${ev.verificationStatus}] ${ev.label}: ${ev.value}`,
        marginX + 1.5,
        contentWidth - 3,
        { fontSize: 8.5 }
      );
    }
  }

  // --- Source Verification Status ---
  drawSectionHeading('Source Verification Status');
  for (const [sourceKey, entry] of Object.entries(report.sourceStatuses)) {
    const label = SOURCE_LABELS[sourceKey] ?? sourceKey;
    drawWrappedText(
      `• ${label} [${entry.status.toUpperCase()}]: ${entry.message}`,
      marginX + 1.5,
      contentWidth - 3,
      { fontSize: 8.5 }
    );
  }

  // --- Recommendations ---
  drawSectionHeading('Recommended Safety Actions');
  localized.recommendations.forEach((step, idx) => {
    drawWrappedText(`${idx + 1}. ${step}`, marginX + 1.5, contentWidth - 3, {
      fontSize: 9.2,
    });
  });

  // --- Page Footers ---
  const totalPages = doc.getNumberOfPages();
  for (let i = 1; i <= totalPages; i += 1) {
    doc.setPage(i);
    doc.setDrawColor(226, 232, 240);
    doc.line(marginX, pageHeight - 12, pageWidth - marginX, pageHeight - 12);
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(7.5);
    doc.setTextColor(100, 116, 139);
    doc.text(
      'Generated locally in your browser by ScamShield AI - Zero-login privacy-first security report',
      marginX,
      pageHeight - 7.5
    );
    doc.text(`Page ${i} of ${totalPages}`, pageWidth - marginX, pageHeight - 7.5, {
      align: 'right',
    });
  }

  return {
    doc,
    filename: `ScamShield-Report-${report.scanId}.pdf`,
    usedUnicodeRaster,
  };
}

export function downloadScanPdf(
  report: AnyDisplayReport,
  languageOverride?: ExplanationLanguage
): string {
  const { doc, filename } = buildPdfReportDocument(report, languageOverride);
  doc.save(filename);
  return filename;
}
