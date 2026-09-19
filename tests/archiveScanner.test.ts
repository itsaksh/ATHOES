import { describe, it, expect } from 'vitest';
import { ZipFile } from 'yazl';
import { gzipSync } from 'zlib';
import { scanZipBuffer, scanGzipBuffer, ARCHIVE_LIMITS, type ArchiveLimits } from '../desktop/scanner/archiveScanner';

function buildZip(entries: { name: string; content: Buffer }[]): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const zip = new ZipFile();
    for (const e of entries) zip.addBuffer(e.content, e.name);
    const chunks: Buffer[] = [];
    zip.outputStream.on('data', (c) => chunks.push(c));
    zip.outputStream.on('end', () => resolve(Buffer.concat(chunks)));
    zip.outputStream.on('error', reject);
    zip.end();
  });
}

const testLimits: ArchiveLimits = { ...ARCHIVE_LIMITS };

describe('scanZipBuffer', () => {
  it('finds nothing suspicious in an archive of plain text files', async () => {
    const zip = await buildZip([{ name: 'readme.txt', content: Buffer.from('hello world') }]);
    expect(await scanZipBuffer(zip)).toEqual([]);
  });

  it('flags a double-extension masquerade inside the archive', async () => {
    const zip = await buildZip([{ name: 'invoice.pdf.exe', content: Buffer.from('not a real pe, just for the name check') }]);
    const reasons = await scanZipBuffer(zip);
    expect(reasons.some((r) => r.code === 'double-extension-masquerade' && r.message.includes('invoice.pdf.exe'))).toBe(
      true,
    );
  });

  it('flags a content/extension mismatch for an MZ-header entry disguised with a .pdf name', async () => {
    const mz = Buffer.from([0x4d, 0x5a, 0x90, 0x00, 0x03]);
    const zip = await buildZip([{ name: 'report.pdf', content: mz }]);
    const reasons = await scanZipBuffer(zip);
    expect(reasons.some((r) => r.code === 'content-type-mismatch')).toBe(true);
  });

  it('leaves a genuine pdf-named entry alone', async () => {
    const zip = await buildZip([{ name: 'report.pdf', content: Buffer.from('%PDF-1.4 not a full pdf but not MZ either') }]);
    expect(await scanZipBuffer(zip)).toEqual([]);
  });

  it('detects a zip-bomb entry via an abnormal compression ratio', async () => {
    // 4MB of zero bytes compresses at a huge ratio — a classic zip-bomb shape.
    const zip = await buildZip([{ name: 'payload.bin', content: Buffer.alloc(4 * 1024 * 1024, 0) }]);
    const reasons = await scanZipBuffer(zip, 0, '', { ...testLimits, minBombCheckSize: 1024 });
    expect(reasons.some((r) => r.code === 'archive-suspicious-compression-ratio' && r.severity === 'critical')).toBe(
      true,
    );
  });

  it('stops scanning and reports critical once the entry-count limit is exceeded', async () => {
    const entries = Array.from({ length: 12 }, (_, i) => ({ name: `f${i}.txt`, content: Buffer.from('x') }));
    const zip = await buildZip(entries);
    const reasons = await scanZipBuffer(zip, 0, '', { ...testLimits, maxEntries: 5 });
    expect(reasons.some((r) => r.code === 'archive-too-many-entries' && r.severity === 'critical')).toBe(true);
  });

  it('stops scanning and reports critical once the total-uncompressed-size limit is exceeded', async () => {
    const zip = await buildZip([{ name: 'big.bin', content: Buffer.alloc(2048, 0x41) }]);
    const reasons = await scanZipBuffer(zip, 0, '', { ...testLimits, maxTotalUncompressed: 1024 });
    expect(reasons.some((r) => r.code === 'archive-too-large' && r.severity === 'critical')).toBe(true);
  });

  it('recurses into a nested zip and finds a masquerading file inside it', async () => {
    const innerZip = await buildZip([{ name: 'payload.jpg.exe', content: Buffer.from('inner payload') }]);
    const outerZip = await buildZip([{ name: 'nested.zip', content: innerZip }]);
    const reasons = await scanZipBuffer(outerZip);
    const found = reasons.find((r) => r.code === 'double-extension-masquerade');
    expect(found).toBeDefined();
    expect(found!.message).toContain('nested.zip > payload.jpg.exe');
  });

  it('does not recurse past maxRecursionDepth', async () => {
    const innerZip = await buildZip([{ name: 'payload.jpg.exe', content: Buffer.from('inner payload') }]);
    const outerZip = await buildZip([{ name: 'nested.zip', content: innerZip }]);
    const reasons = await scanZipBuffer(outerZip, 0, '', { ...testLimits, maxRecursionDepth: 0 });
    expect(reasons.some((r) => r.code === 'double-extension-masquerade')).toBe(false);
  });

  it('reports an unreadable archive rather than throwing', async () => {
    const reasons = await scanZipBuffer(Buffer.from('this is not a zip file'));
    expect(reasons).toEqual([
      {
        code: 'archive-unreadable',
        message: 'Could not read this archive — it may be corrupt or not a valid ZIP file.',
        severity: 'info',
      },
    ]);
  });
});

describe('scanGzipBuffer', () => {
  it('finds nothing suspicious in a gzip of a plain text file', () => {
    const gz = gzipSync(Buffer.from('just some notes'));
    expect(scanGzipBuffer(gz, 'notes.txt.gz')).toEqual([]);
  });

  it('flags a content/extension mismatch on the inner (de-suffixed) filename', () => {
    const mz = Buffer.from([0x4d, 0x5a, 0x90, 0x00, 0x03]);
    const gz = gzipSync(mz);
    const reasons = scanGzipBuffer(gz, 'report.pdf.gz');
    expect(reasons.some((r) => r.code === 'content-type-mismatch' && r.message.includes('report.pdf'))).toBe(true);
  });

  it('detects a decompression bomb via an abnormal ratio', () => {
    const gz = gzipSync(Buffer.alloc(4 * 1024 * 1024, 0));
    const reasons = scanGzipBuffer(gz, 'payload.bin.gz', { ...testLimits, minBombCheckSize: 1024 });
    expect(reasons.some((r) => r.code === 'archive-suspicious-compression-ratio' && r.severity === 'critical')).toBe(
      true,
    );
  });

  it('rejects a gzip that would decompress past the configured output limit', () => {
    const gz = gzipSync(Buffer.alloc(2 * 1024 * 1024, 'a'));
    const reasons = scanGzipBuffer(gz, 'huge.bin.gz', { ...testLimits, maxTotalUncompressed: 1024 * 1024 });
    expect(reasons.some((r) => r.code === 'archive-too-large' && r.severity === 'critical')).toBe(true);
  });

  it('reports an unreadable gzip rather than throwing', () => {
    const reasons = scanGzipBuffer(Buffer.from('not gzip data'), 'bad.gz');
    expect(reasons).toEqual([{ code: 'archive-unreadable', message: 'Could not decompress "bad.gz" — it may be corrupt.', severity: 'info' }]);
  });
});
