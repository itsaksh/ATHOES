import { open } from 'fs/promises';
import * as path from 'path';
import type { ScanReason } from './types';

const EXECUTABLE_EXTENSIONS = new Set([
  '.exe', '.scr', '.bat', '.cmd', '.com', '.pif', '.vbs', '.vbe',
  '.js', '.jse', '.wsf', '.wsh', '.ps1', '.msi', '.jar', '.hta', '.lnk', '.cpl',
]);

const MACRO_EXTENSIONS = new Set(['.docm', '.xlsm', '.pptm', '.dotm', '.xltm']);

// Extensions a masquerading file commonly pretends to be.
const DECOY_EXTENSIONS = new Set([
  '.pdf', '.doc', '.docx', '.xls', '.xlsx', '.jpg', '.jpeg', '.png',
  '.txt', '.zip', '.mp3', '.mp4', '.gif',
]);

const SUSPICIOUS_SCRIPT_PATTERNS: { pattern: RegExp; label: string }[] = [
  { pattern: /downloadstring|downloadfile/i, label: 'remote payload download call' },
  { pattern: /invoke-expression|iex\s*\(/i, label: 'dynamic code execution (Invoke-Expression)' },
  { pattern: /frombase64string/i, label: 'base64-encoded payload decoding' },
  { pattern: /wscript\.shell|new activexobject/i, label: 'Windows shell automation object' },
  { pattern: /-enc(odedcommand)?\s+[a-z0-9+/=]{40,}/i, label: 'encoded PowerShell command' },
  { pattern: /hidden.{0,20}windowstyle|windowstyle.{0,20}hidden/i, label: 'hidden window execution' },
];

function ext(fileName: string): string {
  return path.extname(fileName).toLowerCase();
}

/** Reads only the first N bytes of a file — enough for magic-byte and script sniffing. */
async function readPrefix(filePath: string, bytes: number): Promise<Buffer> {
  const handle = await open(filePath, 'r');
  try {
    const buf = Buffer.alloc(bytes);
    const { bytesRead } = await handle.read(buf, 0, bytes, 0);
    return buf.subarray(0, bytesRead);
  } finally {
    await handle.close();
  }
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

export function checkMacroExtension(fileName: string): ScanReason | null {
  if (MACRO_EXTENSIONS.has(ext(fileName))) {
    return {
      code: 'macro-enabled-document',
      message: 'Macro-enabled Office document — macros can run code on open.',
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

/** Detects a PE/MZ executable header hiding behind a non-executable extension. */
export async function checkContentTypeMismatch(filePath: string, fileName: string): Promise<ScanReason | null> {
  const e = ext(fileName);
  if (!DECOY_EXTENSIONS.has(e)) return null;
  const prefix = await readPrefix(filePath, 2);
  if (prefix.length >= 2 && prefix[0] === 0x4d && prefix[1] === 0x5a) {
    return {
      code: 'content-type-mismatch',
      message: `File has a "${e}" extension but its content is a Windows executable (MZ header).`,
      severity: 'critical',
    };
  }
  return null;
}

/** Scans script-type files for common dropper/downloader patterns. */
export async function checkScriptContent(filePath: string, fileName: string): Promise<ScanReason[]> {
  const e = ext(fileName);
  if (!['.js', '.vbs', '.ps1', '.hta', '.wsf', '.jse', '.bat', '.cmd'].includes(e)) return [];
  let text: string;
  try {
    const buf = await readPrefix(filePath, 65536);
    text = buf.toString('utf8');
  } catch {
    return [];
  }
  const reasons: ScanReason[] = [];
  for (const { pattern, label } of SUSPICIOUS_SCRIPT_PATTERNS) {
    if (pattern.test(text)) {
      reasons.push({
        code: 'suspicious-script-pattern',
        message: `Script contains a ${label}.`,
        severity: 'critical',
      });
    }
  }
  return reasons;
}

export async function runHeuristics(filePath: string, fileName: string): Promise<ScanReason[]> {
  const reasons: ScanReason[] = [];

  const doubleExt = checkDoubleExtension(fileName);
  if (doubleExt) reasons.push(doubleExt);

  const mismatch = await checkContentTypeMismatch(filePath, fileName);
  if (mismatch) reasons.push(mismatch);

  // Skip the plain executable-extension warning if the sharper double-extension
  // or content-mismatch checks already explain why the file is dangerous.
  if (!doubleExt && !mismatch) {
    const execExt = checkExecutableExtension(fileName);
    if (execExt) reasons.push(execExt);
  }

  const macro = checkMacroExtension(fileName);
  if (macro) reasons.push(macro);

  reasons.push(...(await checkScriptContent(filePath, fileName)));

  return reasons;
}
