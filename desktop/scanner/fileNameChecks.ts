import * as path from 'path';
import type { ScanReason } from './types';

// Pure, filename/content-only checks with no filesystem access — shared by
// the live-file heuristics (heuristics.ts) and the in-memory archive-entry
// scanner (archiveScanner.ts). Kept in their own module so those two don't
// import each other.

export const EXECUTABLE_EXTENSIONS = new Set([
  '.exe', '.scr', '.bat', '.cmd', '.com', '.pif', '.vbs', '.vbe',
  '.js', '.jse', '.wsf', '.wsh', '.ps1', '.msi', '.jar', '.hta', '.lnk', '.cpl',
]);

// Extensions a masquerading file commonly pretends to be.
export const DECOY_EXTENSIONS = new Set([
  '.pdf', '.doc', '.docx', '.xls', '.xlsx', '.jpg', '.jpeg', '.png',
  '.txt', '.zip', '.mp3', '.mp4', '.gif',
]);

function ext(fileName: string): string {
  return path.extname(fileName).toLowerCase();
}

export function checkExecutableExtension(fileName: string): ScanReason | null {
  const e = ext(fileName);
  if (EXECUTABLE_EXTENSIONS.has(e)) {
    return {
      code: 'executable-extension',
      message: `File extension "${e}" runs code directly when opened.`,
      severity: 'warning',
    };
  }
  return null;
}

/** Flags names like "invoice.pdf.exe" where a real document extension hides an executable one. */
export function checkDoubleExtension(fileName: string): ScanReason | null {
  const parts = fileName.split('.');
  if (parts.length < 3) return null;
  const last = `.${parts[parts.length - 1].toLowerCase()}`;
  const secondLast = `.${parts[parts.length - 2].toLowerCase()}`;
  if (EXECUTABLE_EXTENSIONS.has(last) && DECOY_EXTENSIONS.has(secondLast)) {
    return {
      code: 'double-extension-masquerade',
      message: `File name disguises an executable as "${secondLast}" (e.g. "${fileName}").`,
      severity: 'critical',
    };
  }
  return null;
}

/** Pure MZ-header-vs-extension check, reused for both real files and in-memory archive entries. */
export function checkContentTypeMismatchFromPrefix(prefix: Buffer, fileName: string): ScanReason | null {
  const e = ext(fileName);
  if (!DECOY_EXTENSIONS.has(e)) return null;
  if (prefix.length >= 2 && prefix[0] === 0x4d && prefix[1] === 0x5a) {
    return {
      code: 'content-type-mismatch',
      message: `File has a "${e}" extension but its content is a Windows executable (MZ header).`,
      severity: 'critical',
    };
  }
  return null;
}
