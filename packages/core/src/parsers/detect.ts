import type { CanonicalSbom } from '../types.js';
import { parseCycloneDxJson } from './cyclonedx.js';
import { parseSpdx23Json, parseSpdx301JsonLd } from './spdx.js';

export function parseSbomString(input: string): CanonicalSbom {
  const trimmed = input.trim();
  if (!trimmed) {
    throw new Error('Empty SBOM input. Provide a valid CycloneDX (1.4–1.6) or SPDX (2.3 / 3.0.1) JSON document.');
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch (err) {
    throw new Error(
      `Invalid JSON SBOM input: ${err instanceof Error ? err.message : String(err)}. AnnexSeal expects CycloneDX JSON or SPDX JSON/JSON-LD.`,
    );
  }

  return parseSbomObject(parsed);
}

export function parseSbomObject(doc: unknown): CanonicalSbom {
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) {
    throw new Error('SBOM root must be a JSON object.');
  }
  const obj = doc as Record<string, unknown>;

  if (obj.bomFormat === 'CycloneDX' || typeof obj.specVersion === 'string') {
    return parseCycloneDxJson(obj);
  }

  if (Array.isArray(obj['@graph']) || (typeof obj['@context'] === 'string' && obj['@context'].includes('spdx.org/rdf/3.'))) {
    return parseSpdx301JsonLd(obj);
  }

  if (typeof obj.spdxVersion === 'string' || Array.isArray(obj.packages)) {
    return parseSpdx23Json(obj);
  }

  throw new Error(
    'Unrecognized SBOM schema. Expected CycloneDX JSON (bomFormat: "CycloneDX"), SPDX 2.3 JSON (spdxVersion), or SPDX 3.0.1 JSON-LD (@graph).',
  );
}
