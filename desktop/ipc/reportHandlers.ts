import type { IpcMain, BrowserWindow } from 'electron';
import { dialog } from 'electron';
import { writeFile } from 'fs/promises';
import * as path from 'path';

import type { Store } from '../database/store';
import { buildReport } from '../reports/build';
import { createReportDataSource } from '../reports/source';
import { renderReport, suggestedFileName } from '../reports/render';
import {
  REPORT_LIMITS,
  ReportFormat,
  ReportType,
  TimeRange,
  type ExportResult,
  type Report,
} from '../reports/types';

/**
 * IPC surface for Security Reports. Two channels, both read-only with
 * respect to security state.
 *
 * ── The export threat model ──────────────────────────────────────────────
 * Two rules matter more than anything else here, and both are about what the
 * renderer is NOT allowed to supply:
 *
 *   1. The renderer never supplies report CONTENT. It sends a type, a range
 *      and a format; the main process rebuilds the report from the store and
 *      renders it. If content came from the renderer, "export a report" would
 *      be an arbitrary-file-write primitive wearing a friendly name.
 *
 *   2. The renderer never supplies a PATH. The destination comes only from
 *      the user, through the native save dialog. Nothing accepts a path from
 *      anywhere else, so there is no traversal to attempt.
 *
 * The result deliberately returns the file's BASENAME, never its full path,
 * keeping the standing rule that filesystem paths do not reach the renderer.
 */

const VALID_TYPES = new Set<string>(Object.values(ReportType));
const VALID_RANGES = new Set<string>(Object.values(TimeRange));
const VALID_FORMATS = new Set<string>(Object.values(ReportFormat));

/** Closed-set validation. Anything unrecognised falls back to a safe default. */
function readType(raw: unknown): ReportType {
  return typeof raw === 'string' && VALID_TYPES.has(raw) ? (raw as ReportType) : ReportType.SECURITY_OVERVIEW;
}

function readRange(raw: unknown): TimeRange {
  return typeof raw === 'string' && VALID_RANGES.has(raw) ? (raw as TimeRange) : TimeRange.ALL_TIME;
}

function readFormat(raw: unknown): ReportFormat {
  return typeof raw === 'string' && VALID_FORMATS.has(raw) ? (raw as ReportFormat) : ReportFormat.MARKDOWN;
}

function optionsOf(raw: unknown): { type: ReportType; range: TimeRange; format: ReportFormat } {
  const input = typeof raw === 'object' && raw !== null ? (raw as Record<string, unknown>) : {};
  return { type: readType(input.type), range: readRange(input.range), format: readFormat(input.format) };
}

export function registerReportHandlers(
  ipcMain: IpcMain,
  store: Store,
  getWindow: () => BrowserWindow | null,
): void {
  const source = createReportDataSource(store);

  ipcMain.handle('athoes:get-report', async (_event, raw?: unknown): Promise<Report> => {
    const { type, range } = optionsOf(raw);
    return buildReport(source, type, range);
  });

  ipcMain.handle('athoes:export-report', async (_event, raw?: unknown): Promise<ExportResult> => {
    const { type, range, format } = optionsOf(raw);

    try {
      // Rebuilt here, from the store, at this moment. Nothing about the
      // content of the file comes from the renderer.
      const report = buildReport(source, type, range);
      const contents = renderReport(report, format);

      if (Buffer.byteLength(contents, 'utf8') > REPORT_LIMITS.exportBytes) {
        return { status: 'error', message: 'That report is too large to export. Try a shorter time range.' };
      }

      const win = getWindow();
      const options = {
        title: `Export ${report.title}`,
        defaultPath: suggestedFileName(report, format),
        filters:
          format === ReportFormat.JSON
            ? [{ name: 'JSON', extensions: ['json'] }]
            : [{ name: 'Markdown', extensions: ['md'] }],
      };
      const result = win ? await dialog.showSaveDialog(win, options) : await dialog.showSaveDialog(options);

      if (result.canceled || !result.filePath) return { status: 'cancelled' };

      // `result.filePath` is the location the user chose in the OS dialog.
      // It is the only path this handler ever sees.
      await writeFile(result.filePath, contents, 'utf8');

      return {
        status: 'saved',
        // Basename only: the renderer is told what was written, not where.
        fileName: path.basename(result.filePath),
        bytes: Buffer.byteLength(contents, 'utf8'),
      };
    } catch (error) {
      // A failed export must never take anything else down with it, and the
      // underlying message can name a path, so it is logged rather than sent.
      console.error('[ATHOES] report export failed', error);
      return { status: 'error', message: 'The report could not be saved.' };
    }
  });
}
