// Minimal, dependency-free PE (Portable Executable) static analyzer.
// Reads structure only — never maps sections into memory or executes anything.
// Every field access is bounds-checked so a truncated/malformed file yields a
// partial result (or null) instead of throwing.

export interface PeSection {
  name: string;
  virtualSize: number;
  rawSize: number;
  entropy: number;
}

export interface PeAnalysis {
  architecture: string;
  isDll: boolean;
  sections: PeSection[];
  importedDlls: string[];
  importedFunctions: string[];
  suspiciousImports: string[];
  hasEmbeddedSignature: boolean;
  hasOverlay: boolean;
  overlayBytes: number;
  compileTimestamp: Date | null;
  compileTimestampAnomalous: boolean;
}

const MACHINE_NAMES: Record<number, string> = {
  0x014c: 'x86',
  0x8664: 'x64',
  0x01c0: 'ARM',
  0xaa64: 'ARM64',
  0x01c4: 'ARMv7 Thumb',
};

// A modest, curated set of Windows APIs whose presence — not their mere
// existence, which many legitimate programs also import — is a meaningful
// piece of evidence when combined with other signals. Grouped so a caller
// can tell "classic process injection" apart from a lone, weaker hit.
const INJECTION_APIS = new Set([
  'virtualallocex',
  'writeprocessmemory',
  'createremotethread',
  'ntunmapviewofsection',
  'queueuserapc',
  'setthreadcontext',
]);
const OTHER_SUSPICIOUS_APIS = new Set([
  'winexec',
  'shellexecutea',
  'shellexecutew',
  'urldownloadtofilea',
  'urldownloadtofilew',
  'internetopenurla',
  'internetopenurlw',
  'winhttpopen',
  'regsetvalueexa',
  'regsetvalueexw',
  'regcreatekeyexa',
  'regcreatekeyexw',
  'setwindowshookexa',
  'setwindowshookexw',
  'getasynckeystate',
  'isdebuggerpresent',
  'checkremotedebuggerpresent',
  'cryptunprotectdata',
]);

const HIGH_ENTROPY_THRESHOLD = 7.2;
const MAX_ANALYZABLE_SIZE = 50 * 1024 * 1024; // 50MB — deep static analysis is skipped past this
const MAX_IMPORT_DLLS = 50;
const MAX_IMPORT_FUNCTIONS = 500;

function shannonEntropy(buf: Buffer): number {
  if (buf.length === 0) return 0;
  const counts = new Array<number>(256).fill(0);
  for (let i = 0; i < buf.length; i++) counts[buf[i]]++;
  let entropy = 0;
  for (const count of counts) {
    if (count === 0) continue;
    const p = count / buf.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

interface SectionHeaderRaw {
  name: string;
  virtualSize: number;
  virtualAddress: number;
  rawSize: number;
  rawPointer: number;
}

function rvaToOffset(sections: SectionHeaderRaw[], rva: number): number | null {
  for (const s of sections) {
    const size = Math.max(s.virtualSize, s.rawSize);
    if (rva >= s.virtualAddress && rva < s.virtualAddress + size) {
      return s.rawPointer + (rva - s.virtualAddress);
    }
  }
  return null;
}

function readAsciiZ(buf: Buffer, offset: number, maxLen: number): string | null {
  if (offset < 0 || offset >= buf.length) return null;
  const end = Math.min(buf.length, offset + maxLen);
  let i = offset;
  while (i < end && buf[i] !== 0) i++;
  if (i === offset) return '';
  return buf.toString('ascii', offset, i);
}

/** Parses PE structure from an in-memory buffer. Returns null if this isn't a valid MZ/PE file. */
export function analyzePe(buffer: Buffer): PeAnalysis | null {
  try {
    if (buffer.length < 0x40 || buffer[0] !== 0x4d || buffer[1] !== 0x5a) return null; // 'MZ'
    if (buffer.length > MAX_ANALYZABLE_SIZE) return null;

    const peOffset = buffer.readUInt32LE(0x3c);
    if (peOffset + 24 > buffer.length) return null;
    if (buffer.readUInt32LE(peOffset) !== 0x00004550) return null; // 'PE\0\0'

    const machine = buffer.readUInt16LE(peOffset + 4);
    const numberOfSections = buffer.readUInt16LE(peOffset + 6);
    const timeDateStamp = buffer.readUInt32LE(peOffset + 8);
    const sizeOfOptionalHeader = buffer.readUInt16LE(peOffset + 20);
    const characteristics = buffer.readUInt16LE(peOffset + 22);
    const isDll = (characteristics & 0x2000) !== 0;

    const optHeaderOffset = peOffset + 24;
    let dataDirectoryOffset: number | null = null;
    let numberOfRvaAndSizes = 0;

    if (sizeOfOptionalHeader >= 2 && optHeaderOffset + 2 <= buffer.length) {
      const magic = buffer.readUInt16LE(optHeaderOffset);
      const isPe32Plus = magic === 0x20b;
      const rvaCountOffset = optHeaderOffset + (isPe32Plus ? 108 : 92);
      if (rvaCountOffset + 4 <= buffer.length) {
        numberOfRvaAndSizes = buffer.readUInt32LE(rvaCountOffset);
        dataDirectoryOffset = rvaCountOffset + 4;
      }
    }

    const sectionTableOffset = optHeaderOffset + sizeOfOptionalHeader;
    const sections: SectionHeaderRaw[] = [];
    const sectionResults: PeSection[] = [];
    let maxRawEnd = 0;

    for (let i = 0; i < numberOfSections; i++) {
      const base = sectionTableOffset + i * 40;
      if (base + 40 > buffer.length) break;
      const rawName = buffer.toString('ascii', base, base + 8).replace(/\0+$/, '');
      const virtualSize = buffer.readUInt32LE(base + 8);
      const virtualAddress = buffer.readUInt32LE(base + 12);
      const rawSize = buffer.readUInt32LE(base + 16);
      const rawPointer = buffer.readUInt32LE(base + 20);

      sections.push({ name: rawName, virtualSize, virtualAddress, rawSize, rawPointer });

      const rawEnd = rawPointer + rawSize;
      if (rawEnd <= buffer.length) maxRawEnd = Math.max(maxRawEnd, rawEnd);

      const slice =
        rawPointer >= 0 && rawSize > 0 && rawPointer + rawSize <= buffer.length
          ? buffer.subarray(rawPointer, rawPointer + rawSize)
          : Buffer.alloc(0);
      sectionResults.push({ name: rawName, virtualSize, rawSize, entropy: shannonEntropy(slice) });
    }

    // Imports (Data Directory index 1).
    const importedDlls: string[] = [];
    const importedFunctions: string[] = [];
    if (dataDirectoryOffset !== null && numberOfRvaAndSizes > 1) {
      const importDirEntryOffset = dataDirectoryOffset + 1 * 8;
      if (importDirEntryOffset + 8 <= buffer.length) {
        const importRva = buffer.readUInt32LE(importDirEntryOffset);
        const importSize = buffer.readUInt32LE(importDirEntryOffset + 4);
        if (importRva > 0 && importSize > 0) {
          let descOffset = rvaToOffset(sections, importRva);
          while (descOffset !== null && descOffset + 20 <= buffer.length && importedDlls.length < MAX_IMPORT_DLLS) {
            const nameRva = buffer.readUInt32LE(descOffset + 12);
            const originalFirstThunk = buffer.readUInt32LE(descOffset);
            const firstThunk = buffer.readUInt32LE(descOffset + 16);
            if (nameRva === 0 && originalFirstThunk === 0 && firstThunk === 0) break; // null terminator

            const nameOffset = rvaToOffset(sections, nameRva);
            const dllName = nameOffset !== null ? readAsciiZ(buffer, nameOffset, 256) : null;
            if (dllName) importedDlls.push(dllName);

            const thunkRva = originalFirstThunk || firstThunk;
            let thunkOffset = rvaToOffset(sections, thunkRva);
            while (thunkOffset !== null && thunkOffset + 4 <= buffer.length && importedFunctions.length < MAX_IMPORT_FUNCTIONS) {
              const thunkValue = buffer.readUInt32LE(thunkOffset);
              if (thunkValue === 0) break;
              if ((thunkValue & 0x80000000) === 0) {
                // Named import: thunkValue is an RVA to IMAGE_IMPORT_BY_NAME { Hint(2), Name(ASCIZ) }.
                const importByNameOffset = rvaToOffset(sections, thunkValue);
                const fnName = importByNameOffset !== null ? readAsciiZ(buffer, importByNameOffset + 2, 256) : null;
                if (fnName) importedFunctions.push(fnName);
              }
              thunkOffset += 4;
            }

            descOffset += 20;
          }
        }
      }
    }

    const suspiciousImports = importedFunctions.filter((fn) => {
      const lower = fn.toLowerCase();
      return INJECTION_APIS.has(lower) || OTHER_SUSPICIOUS_APIS.has(lower);
    });

    // Embedded Authenticode signature: Data Directory index 4's VirtualAddress
    // is a raw file offset (not an RVA) into the certificate table.
    let hasEmbeddedSignature = false;
    if (dataDirectoryOffset !== null && numberOfRvaAndSizes > 4) {
      const securityEntryOffset = dataDirectoryOffset + 4 * 8;
      if (securityEntryOffset + 8 <= buffer.length) {
        const certSize = buffer.readUInt32LE(securityEntryOffset + 4);
        hasEmbeddedSignature = certSize > 0;
      }
    }

    const overlayBytes = maxRawEnd > 0 ? Math.max(0, buffer.length - maxRawEnd) : 0;

    const compileTimestamp = timeDateStamp > 0 ? new Date(timeDateStamp * 1000) : null;
    const compileTimestampAnomalous =
      compileTimestamp !== null && (compileTimestamp.getFullYear() < 1993 || compileTimestamp.getTime() > Date.now() + 24 * 60 * 60 * 1000);

    return {
      architecture: MACHINE_NAMES[machine] ?? `unknown (0x${machine.toString(16)})`,
      isDll,
      sections: sectionResults,
      importedDlls,
      importedFunctions,
      suspiciousImports,
      hasEmbeddedSignature,
      hasOverlay: overlayBytes > 64,
      overlayBytes,
      compileTimestamp,
      compileTimestampAnomalous,
    };
  } catch {
    // Any malformed/truncated structure fails safe: treat as "not analyzable", never throw.
    return null;
  }
}

/** Returns the imported names that are process-injection APIs (a subset of suspiciousImports). */
export function getInjectionApiHits(importedFunctions: string[]): string[] {
  return importedFunctions.filter((fn) => INJECTION_APIS.has(fn.toLowerCase()));
}

export { HIGH_ENTROPY_THRESHOLD };
