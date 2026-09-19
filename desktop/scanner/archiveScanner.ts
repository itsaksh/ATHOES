import * as yauzl from 'yauzl';
import * as zlib from 'zlib';
import * as path from 'path';
import type { ScanReason } from './types';
import { checkDoubleExtension, checkExecutableExtension, checkContentTypeMismatchFromPrefix } from './fileNameChecks';

export interface ArchiveLimits {
  maxEntries: number;
  maxTotalUncompressed: number;
  maxCompressionRatio: number;
  maxRecursionDepth: number;
  maxEntryScanSize: number;
  minBombCheckSize: number;
}

// Bounds that keep archive scanning from becoming a zip-bomb / resource-exhaustion
// vector itself. Nothing here is ever extracted to disk — entries are read
// into memory, inspected, and discarded. Exposed as a parameter (defaulting
// to this) rather than only a module constant so tests can exercise the
// protection paths without generating hundreds of MB of fixture data.
export const ARCHIVE_LIMITS: ArchiveLimits = {
  maxEntries: 2000,
  maxTotalUncompressed: 500 * 1024 * 1024, // 500MB
  maxCompressionRatio: 100,
  maxRecursionDepth: 2,
  maxEntryScanSize: 10 * 1024 * 1024, // per-entry cap for in-memory content inspection
  minBombCheckSize: 1 * 1024 * 1024, // ignore small files' ratio — normal text compresses >100:1 too
};

function streamToBuffer(stream: NodeJS.ReadableStream): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    stream.on('data', (chunk) => chunks.push(chunk as Buffer));
    stream.on('end', () => resolve(Buffer.concat(chunks)));
    stream.on('error', reject);
  });
}

/**
 * Scans a ZIP (or JAR) archive from an in-memory buffer: entry names for
 * double-extension/executable-extension masquerading, per-entry compression
 * ratio for zip-bomb detection, and — for small entries — the decompressed
 * content's magic bytes for a content/extension mismatch. Recurses into
 * nested ZIP/JAR entries up to maxRecursionDepth.
 */
export async function scanZipBuffer(
  buffer: Buffer,
  depth = 0,
  entryPrefix = '',
  limits: ArchiveLimits = ARCHIVE_LIMITS,
): Promise<ScanReason[]> {
  const reasons: ScanReason[] = [];

  let zipfile;
  try {
    zipfile = await yauzl.fromBufferPromise(buffer, { lazyEntries: true, validateEntrySizes: true });
  } catch {
    return [
      {
        code: 'archive-unreadable',
        message: 'Could not read this archive — it may be corrupt or not a valid ZIP file.',
        severity: 'info',
      },
    ];
  }

  let totalUncompressed = 0;
  let entryCount = 0;

  try {
    for await (const entry of zipfile.eachEntry()) {
      entryCount++;
      if (entryCount > limits.maxEntries) {
        reasons.push({
          code: 'archive-too-many-entries',
          message: `Archive contains more than ${limits.maxEntries} entries — stopped scanning early (possible zip bomb).`,
          severity: 'critical',
        });
        break;
      }

      totalUncompressed += entry.uncompressedSize;
      if (totalUncompressed > limits.maxTotalUncompressed) {
        reasons.push({
          code: 'archive-too-large',
          message: `Archive would expand past ${Math.round(limits.maxTotalUncompressed / (1024 * 1024))}MB — stopped scanning early (possible zip bomb).`,
          severity: 'critical',
        });
        break;
      }

      if (/\/$/.test(entry.fileName)) continue; // directory entry
      const displayName = entryPrefix + entry.fileName;

      const ratio = entry.uncompressedSize / Math.max(entry.compressedSize, 1);
      if (entry.uncompressedSize > limits.minBombCheckSize && ratio > limits.maxCompressionRatio) {
        reasons.push({
          code: 'archive-suspicious-compression-ratio',
          message: `"${displayName}" compresses at ${Math.round(ratio)}:1 — unusually high, a hallmark of a zip-bomb entry.`,
          severity: 'critical',
        });
      }

      const doubleExt = checkDoubleExtension(entry.fileName);
      if (doubleExt) {
        reasons.push({ ...doubleExt, message: `"${displayName}": ${doubleExt.message}` });
      } else {
        const execExt = checkExecutableExtension(entry.fileName);
        if (execExt) reasons.push({ ...execExt, message: `"${displayName}": ${execExt.message}` });
      }

      if (entry.uncompressedSize > 0 && entry.uncompressedSize <= limits.maxEntryScanSize) {
        try {
          const stream = await zipfile.openReadStreamPromise(entry);
          const content = await streamToBuffer(stream);

          const mismatch = checkContentTypeMismatchFromPrefix(content.subarray(0, 2), entry.fileName);
          if (mismatch) reasons.push({ ...mismatch, message: `"${displayName}": ${mismatch.message}` });

          const nestedExt = path.extname(entry.fileName).toLowerCase();
          if ((nestedExt === '.zip' || nestedExt === '.jar') && depth < limits.maxRecursionDepth) {
            const nested = await scanZipBuffer(content, depth + 1, `${displayName} > `, limits);
            reasons.push(...nested);
          }
        } catch {
          // Unreadable individual entry — skip it, don't fail the whole scan.
        }
      }
    }
  } catch {
    reasons.push({
      code: 'archive-unreadable',
      message: 'Archive reading stopped due to an internal error.',
      severity: 'info',
    });
  } finally {
    zipfile.close();
  }

  return reasons;
}

/**
 * Scans a standalone .gz file: decompresses it bounded by maxOutputLength
 * (Node's zlib throws rather than allocating past that, so a decompression
 * bomb is rejected instead of exhausting memory), then applies the same
 * ratio and content/extension checks as a ZIP entry.
 */
export function scanGzipBuffer(buffer: Buffer, fileName: string, limits: ArchiveLimits = ARCHIVE_LIMITS): ScanReason[] {
  const reasons: ScanReason[] = [];

  let decompressed: Buffer;
  try {
    decompressed = zlib.gunzipSync(buffer, { maxOutputLength: limits.maxTotalUncompressed });
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code === 'ERR_BUFFER_TOO_LARGE') {
      reasons.push({
        code: 'archive-too-large',
        message: `Decompressing "${fileName}" would exceed ${Math.round(limits.maxTotalUncompressed / (1024 * 1024))}MB — stopped early (possible decompression bomb).`,
        severity: 'critical',
      });
    } else {
      reasons.push({
        code: 'archive-unreadable',
        message: `Could not decompress "${fileName}" — it may be corrupt.`,
        severity: 'info',
      });
    }
    return reasons;
  }

  const ratio = decompressed.length / Math.max(buffer.length, 1);
  if (decompressed.length > limits.minBombCheckSize && ratio > limits.maxCompressionRatio) {
    reasons.push({
      code: 'archive-suspicious-compression-ratio',
      message: `"${fileName}" expands at ${Math.round(ratio)}:1 — unusually high, a hallmark of a decompression bomb.`,
      severity: 'critical',
    });
  }

  const innerName = fileName.replace(/\.gz$/i, '');
  if (decompressed.length <= limits.maxEntryScanSize) {
    const mismatch = checkContentTypeMismatchFromPrefix(decompressed.subarray(0, 2), innerName);
    if (mismatch) reasons.push({ ...mismatch, message: `"${innerName}" (inside ${fileName}): ${mismatch.message}` });

    const doubleExt = checkDoubleExtension(innerName);
    if (doubleExt) reasons.push({ ...doubleExt, message: `"${innerName}" (inside ${fileName}): ${doubleExt.message}` });
  }

  return reasons;
}
