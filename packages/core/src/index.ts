export * from './types.js';
export { BSI_CRA_RULES, RULE_BY_ID } from './rules/bsi-tr03183-2.js';
export { parseSbomObject, parseSbomString } from './parsers/detect.js';
export { parseCycloneDxJson, detectCycloneDxFormat } from './parsers/cyclonedx.js';
export { parseCycloneDxXml } from './parsers/cyclonedx-xml.js';
export { parseSpdx23Json, parseSpdx301JsonLd } from './parsers/spdx.js';
export { parseSpdxTagValue } from './parsers/spdx-tv.js';
export { parseLockfile, detectLockfileType, encodeNpmPurl } from './parsers/lockfiles.js';
export { validateSbom, reportToSarif, COMMON_SPDX_LICENSES } from './validator/validate.js';
export {
  analyzeLicensePolicy,
  classifyLicenseExpression,
  isCopyleftEscalation,
} from './validator/license-policy.js';
export { healSbom, computeSha512Hex } from './healer/heal.js';
export { serializeCycloneDx16, serializeSpdx301, deterministicUuid } from './healer/convert.js';
export { diffSboms } from './diff/diff.js';
export { mergeSboms } from './merge/merge.js';
export { CRA_PRODUCT_CATEGORIES, classifyCraProduct } from './cra/classifier.js';
export {
  BUILTIN_KEV_FEED_VERSION,
  BUILTIN_KEV_INDEX,
  compareVersions,
  satisfiesRange,
} from './vex/kev-index.js';
export {
  CISA_KEV_CATALOG_VERSION,
  CISA_KEV_CATALOG_DATE,
  CISA_KEV_TOTAL_COUNT,
  scanOfflineKev,
  generateOpenVex,
  generateCsaf20Vex,
  type OpenVexDocument,
} from './vex/vex-engine.js';
export { createZipArchive, readZipArchive, crc32 } from './packager/zip.js';
export { createAnnexViiBundle, verifyAnnexViiBundle } from './packager/annex-vii.js';
export { generateEnisaSrpDossier, ENISA_SRP_PORTAL_URL } from './packager/enisa-srp.js';
export {
  sha256Hex,
  sha512Hex,
  generateEd25519Keypair,
  publicKeyFromPrivateHex,
  signEd25519,
  verifyEd25519,
  base64UrlEncode,
  base64UrlDecode,
} from './licensing/crypto.js';
export {
  DEFAULT_LICENSE_PUBLIC_KEY_HEX,
  LICENSE_KEY_PREFIX,
  REVOKED_ORDER_IDS,
  mintSignedLicenseKey,
  verifyOfflineLicenseKey,
  hasProEntitlement,
} from './licensing/ed25519-license.js';
