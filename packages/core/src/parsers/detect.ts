import type { CanonicalSbom } from '../types.js';
import { parseCycloneDxJson } from './cyclonedx.js';
import { parseCycloneDxXml } from './cyclonedx-xml.js';
import { parseSpdx23Json, parseSpdx301JsonLd } from './spdx.js';
import { parseSpdxTagValue } from './spdx-tv.js';

export function parseSbomString(input: string): CanonicalSbom {
  const trimmed = input.trim();
  if (!trimmed) {
    throw new Error(
      'Empty SBOM input. Provide CycloneDX (1.4–1.6 JSON or XML) or SPDX (2.2/2.3 Tag-Value/JSON or 3.0.1 JSON-LD).',
    );
  }

  // 1. CycloneDX XML (Maven / Gradle / .NET plugins)
  if (trimmed.startsWith('<?xml') || trimmed.startsWith('<bom')) {
    return parseCycloneDxXml(trimmed);
  }

  // 2. SPDX Tag-Value (.spdx — Yocto / Buildroot)
  if (/^SPDXVersion\s*:/im.test(trimmed) || (/^PackageName\s*:/im.test(trimmed) && !trimmed.startsWith('{'))) {
    return parseSpdxTagValue(trimmed);
  }

  // 3. JSON / JSON-LD (CycloneDX 1.4-1.6, SPDX 2.3, SPDX 3.0.1)
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch (err) {
    throw new Error(
      `Invalid SBOM input: ${err instanceof Error ? err.message : String(err)}. Supported formats: CycloneDX JSON/XML, SPDX 2.3 JSON/Tag-Value (.spdx), and SPDX 3.0.1 JSON-LD.`,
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

  if (
    Array.isArray(obj['@graph']) ||
    (typeof obj['@context'] === 'string' && obj['@context'].includes('spdx.org/rdf/3.'))
  ) {
    return parseSpdx301JsonLd(obj);
  }

  if (typeof obj.spdxVersion === 'string' || Array.isArray(obj.packages)) {
    return parseSpdx23Json(obj);
  }

  throw new Error(
    'Unrecognized SBOM schema. Expected CycloneDX JSON/XML, SPDX 2.3 JSON/.spdx, or SPDX 3.0.1 JSON-LD.',
  );
}
