import { readFile } from 'fs/promises';
import type { ThreatIntel } from './threatIntel';
import { IndicatorClassification, IndicatorSource, IndicatorType, type ThreatIndicatorInput } from './types';

/**
 * Seeding the local threat-intelligence database.
 *
 * IMPORTANT, AND WORTH BEING BLUNT ABOUT: the seed set is a handful of TEST
 * indicators — the EICAR antivirus test string and two deliberately harmless
 * test domains. It is not a malware database. It gives ATHOES enough to prove
 * the detection path works end to end; it provides no real-world coverage,
 * and nothing here should be read as antivirus-grade intelligence.
 */

/**
 * The EICAR standard antivirus test file. Not malware: a 68-byte string the
 * industry agreed every scanner should flag, so detection can be verified
 * without handling anything dangerous.
 */
export const EICAR_SHA256 = '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f';

/**
 * Indicators ATHOES ships with, so a fresh install still detects EICAR and
 * the test domains even before any blocklist file exists on disk. This is the
 * structured home for what used to live only in the JSON files.
 */
export const BUILT_IN_INDICATORS: readonly ThreatIndicatorInput[] = Object.freeze([
  {
    type: IndicatorType.SHA256,
    value: EICAR_SHA256,
    classification: IndicatorClassification.MALICIOUS,
    source: IndicatorSource.SEED,
    reason: 'EICAR standard antivirus test file',
  },
  {
    type: IndicatorType.DOMAIN,
    value: 'malware.testing.google.test',
    classification: IndicatorClassification.MALICIOUS,
    source: IndicatorSource.SEED,
    reason: 'Google Safe Browsing test domain (safe to visit, used to verify blocking works)',
  },
  {
    type: IndicatorType.DOMAIN,
    value: 'athoes-test-malware.invalid',
    classification: IndicatorClassification.MALICIOUS,
    source: IndicatorSource.SEED,
    reason: 'ATHOES self-test placeholder domain',
  },
]);

interface LegacyHashEntry {
  sha256?: unknown;
  label?: unknown;
}
interface LegacyDomainEntry {
  domain?: unknown;
  label?: unknown;
}

async function readEntries<T>(filePath: string): Promise<T[]> {
  try {
    const parsed = JSON.parse(await readFile(filePath, 'utf8'));
    return Array.isArray(parsed?.entries) ? (parsed.entries as T[]) : [];
  } catch {
    // A missing or unreadable blocklist file is normal on a fresh install.
    return [];
  }
}

/**
 * Imports the pre-Phase-4 JSON blocklists into the indicator table.
 *
 * Runs on every startup but only ever adds what is missing, so it is safe to
 * repeat and never resurrects an indicator the user has since removed... with
 * one honest caveat: an indicator deleted from the database while still
 * present in the JSON file will be re-imported. The JSON files are the
 * shipped defaults, so that is the intended direction of travel for now.
 */
export async function importLegacyBlocklists(
  intel: ThreatIntel,
  hashFilePath: string,
  domainFilePath: string,
): Promise<number> {
  const inputs: ThreatIndicatorInput[] = [];

  for (const entry of await readEntries<LegacyHashEntry>(hashFilePath)) {
    if (typeof entry?.sha256 !== 'string') continue;
    inputs.push({
      type: IndicatorType.SHA256,
      value: entry.sha256,
      classification: IndicatorClassification.MALICIOUS,
      source: IndicatorSource.IMPORT,
      reason: typeof entry.label === 'string' && entry.label ? entry.label : 'Imported hash indicator',
    });
  }

  for (const entry of await readEntries<LegacyDomainEntry>(domainFilePath)) {
    if (typeof entry?.domain !== 'string') continue;
    inputs.push({
      type: IndicatorType.DOMAIN,
      value: entry.domain,
      classification: IndicatorClassification.MALICIOUS,
      source: IndicatorSource.IMPORT,
      reason: typeof entry.label === 'string' && entry.label ? entry.label : 'Imported domain indicator',
    });
  }

  return intel.insertMissing(inputs);
}

/**
 * Brings the indicator table up to at least the built-in baseline, then folds
 * in whatever the local blocklist files hold. Idempotent.
 */
export async function seedThreatIntel(
  intel: ThreatIntel,
  hashFilePath: string,
  domainFilePath: string,
): Promise<{ builtIn: number; imported: number }> {
  const builtIn = intel.insertMissing(BUILT_IN_INDICATORS);
  const imported = await importLegacyBlocklists(intel, hashFilePath, domainFilePath);
  return { builtIn, imported };
}
