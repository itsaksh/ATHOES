import { open, readFile, stat } from 'fs/promises';
import * as path from 'path';
import type { ScanReason } from './types';
import { analyzePe, getInjectionApiHits, HIGH_ENTROPY_THRESHOLD } from './peAnalysis';
import { scanZipBuffer, scanGzipBuffer } from './archiveScanner';
import {
  checkExecutableExtension,
  checkDoubleExtension,
  checkContentTypeMismatchFromPrefix,
} from './fileNameChecks';

export { checkExecutableExtension, checkDoubleExtension, checkContentTypeMismatchFromPrefix };

const ARCHIVE_EXTENSIONS = new Set(['.zip', '.jar', '.gz']);
const ARCHIVE_MAX_READ_SIZE = 500 * 1024 * 1024; // matches ARCHIVE_LIMITS.maxTotalUncompressed

const MACRO_EXTENSIONS = new Set(['.docm', '.xlsm', '.pptm', '.dotm', '.xltm']);

const SUSPICIOUS_SCRIPT_PATTERNS: { pattern: RegExp; label: string }[] = [
  { pattern: /downloadstring|downloadfile/i, label: 'remote payload download call' },
  { pattern: /invoke-expression|iex\s*\(/i, label: 'dynamic code execution (Invoke-Expression)' },
  { pattern: /frombase64string/i, label: 'base64-encoded payload decoding' },
  { pattern: /wscript\.shell|new activexobject/i, label: 'Windows shell automation object' },
  { pattern: /-enc(odedcommand)?\s+[a-z0-9+/=]{40,}/i, label: 'encoded PowerShell command' },
  { pattern: /hidden.{0,20}windowstyle|windowstyle.{0,20}hidden/i, label: 'hidden window execution' },
  // Python
  { pattern: /os\.system\s*\(|subprocess\.(popen|call|run)\s*\(/i, label: 'shell command execution from Python' },
  { pattern: /\beval\s*\(|\bexec\s*\(/i, label: 'dynamic code execution (eval/exec)' },
  { pattern: /base64\.b64decode/i, label: 'base64-encoded payload decoding' },
  { pattern: /urllib\.request\.urlretrieve|requests\.get\s*\(/i, label: 'remote payload download call' },
  // Shell / bash
  { pattern: /curl\s+[^\n]*\|\s*(sudo\s+)?(ba)?sh/i, label: 'pipe a remote download directly into a shell' },
  { pattern: /wget\s+[^\n]*\|\s*(sudo\s+)?(ba)?sh/i, label: 'pipe a remote download directly into a shell' },
  { pattern: /\/dev\/tcp\//i, label: 'raw TCP socket via /dev/tcp (common reverse-shell technique)' },
  { pattern: /\bnc\s+-e\b|\bncat\s+-e\b/i, label: 'netcat spawning a shell on a socket' },
  { pattern: /base64\s+-d\s*\|/i, label: 'base64-decoded payload piped into another command' },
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

/** Detects a PE/MZ executable header hiding behind a non-executable extension. */
export async function checkContentTypeMismatch(filePath: string, fileName: string): Promise<ScanReason | null> {
  const prefix = await readPrefix(filePath, 2);
  return checkContentTypeMismatchFromPrefix(prefix, fileName);
}

/** Scans script-type files for common dropper/downloader patterns. */
export async function checkScriptContent(filePath: string, fileName: string): Promise<ScanReason[]> {
  const e = ext(fileName);
  if (!['.js', '.vbs', '.ps1', '.hta', '.wsf', '.jse', '.bat', '.cmd', '.py', '.pyw', '.sh', '.bash'].includes(e)) return [];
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

const PE_MAX_READ_SIZE = 50 * 1024 * 1024; // matches peAnalysis's own cap

/** Static PE analysis (sections/entropy/imports/signature/overlay/timestamp) — MZ files only, fails safe. */
export async function checkPeIndicators(filePath: string): Promise<ScanReason[]> {
  const prefix = await readPrefix(filePath, 2);
  if (prefix.length < 2 || prefix[0] !== 0x4d || prefix[1] !== 0x5a) return []; // not 'MZ'

  let buffer: Buffer;
  try {
    const stats = await stat(filePath);
    if (stats.size > PE_MAX_READ_SIZE) {
      return [
        {
          code: 'pe-too-large-to-analyze',
          message: `File is ${Math.round(stats.size / (1024 * 1024))}MB — too large for deep static analysis.`,
          severity: 'info',
        },
      ];
    }
    buffer = await readFile(filePath);
  } catch {
    return [];
  }

  const pe = analyzePe(buffer);
  if (!pe) return [];

  const reasons: ScanReason[] = [];

  const highEntropySections = pe.sections.filter((s) => s.entropy > HIGH_ENTROPY_THRESHOLD);
  if (highEntropySections.length > 0) {
    const names = highEntropySections.map((s) => s.name || '(unnamed)').join(', ');
    reasons.push({
      code: 'pe-high-entropy-section',
      message: `Section(s) ${names} have unusually high entropy — often indicates packed or encrypted code.`,
      severity: 'warning',
    });
    if (pe.importedFunctions.length < 5) {
      reasons.push({
        code: 'pe-possible-packing',
        message: 'High-entropy sections combined with very few imported functions is typical of a packed or obfuscated executable.',
        severity: 'warning',
      });
    }
  }

  const injectionHits = getInjectionApiHits(pe.suspiciousImports);
  if (injectionHits.length >= 2) {
    reasons.push({
      code: 'pe-injection-api-combo',
      message: `Imports a combination of process-injection APIs: ${injectionHits.join(', ')}.`,
      severity: 'critical',
    });
  } else if (pe.suspiciousImports.length > 0) {
    reasons.push({
      code: 'pe-suspicious-imports',
      message: `Imports sensitive Windows APIs: ${pe.suspiciousImports.slice(0, 5).join(', ')}.`,
      severity: 'warning',
    });
  }

  reasons.push({
    code: pe.hasEmbeddedSignature ? 'pe-signed' : 'pe-unsigned',
    message: pe.hasEmbeddedSignature
      ? 'File contains an embedded digital signature (certificate chain not verified).'
      : 'File is not digitally signed.',
    severity: 'info',
  });

  if (pe.hasOverlay) {
    reasons.push({
      code: 'pe-overlay-data',
      message: `File contains ${pe.overlayBytes} bytes appended after its last section (overlay data).`,
      severity: 'info',
    });
  }

  if (pe.compileTimestampAnomalous && pe.compileTimestamp) {
    reasons.push({
      code: 'pe-timestamp-anomaly',
      message: `Compile timestamp (${pe.compileTimestamp.toISOString()}) is implausible.`,
      severity: 'info',
    });
  }

  return reasons;
}

/**
 * Archive analysis for .zip/.jar/.gz — recursive, bounded (zip-bomb/entry-count/
 * total-size limits), and entirely in-memory (nothing is ever extracted to disk).
 * Unsupported formats (7z, tar without gzip, rar) are intentionally not handled
 * here rather than faking coverage — see ARCHIVE_EXTENSIONS.
 */
export async function checkArchiveIndicators(filePath: string, fileName: string): Promise<ScanReason[]> {
  const e = ext(fileName);
  if (!ARCHIVE_EXTENSIONS.has(e)) return [];

  let stats;
  try {
    stats = await stat(filePath);
  } catch {
    return [];
  }
  if (stats.size > ARCHIVE_MAX_READ_SIZE) {
    return [
      {
        code: 'archive-too-large-to-read',
        message: `Archive itself is ${Math.round(stats.size / (1024 * 1024))}MB — too large to scan safely.`,
        severity: 'info',
      },
    ];
  }

  let buffer: Buffer;
  try {
    buffer = await readFile(filePath);
  } catch {
    return [];
  }

  try {
    return e === '.gz' ? scanGzipBuffer(buffer, fileName) : await scanZipBuffer(buffer);
  } catch {
    return [{ code: 'archive-unreadable', message: 'Could not safely scan this archive.', severity: 'info' }];
  }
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
  reasons.push(...(await checkPeIndicators(filePath)));
  reasons.push(...(await checkArchiveIndicators(filePath, fileName)));

  return reasons;
}
