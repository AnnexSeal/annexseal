import type { ComplianceRule } from '../types.js';

export const BSI_CRA_RULES: readonly ComplianceRule[] = [
  {
    id: 'BSI-FMT-001',
    slug: 'bsi-fmt-001-outdated-sbom-format-version',
    title: 'SBOM Format Version Below BSI TR-03183-2 v2.1.0 Minimum',
    severity: 'error',
    category: 'format',
    specRef: 'BSI TR-03183-2 v2.1.0 §4 / §5.1',
    autoFixable: true,
    summary:
      'BSI TR-03183-2 v2.1.0 strictly permits CycloneDX >= 1.6 or SPDX >= 3.0.1. Legacy CycloneDX 1.4/1.5 and SPDX 2.2/2.3 documents fail v2.1.0 validation.',
    remediation:
      'Upgrade the SBOM schema deterministically to CycloneDX 1.6 or convert to SPDX 3.0.1 JSON-LD while preserving all component metadata, hashes, and dependency edges.',
    cyclonedxPath: '$.specVersion',
    spdx3Path: '$.@context / creationInfo.specVersion',
  },
  {
    id: 'BSI-DOC-001',
    slug: 'bsi-doc-001-missing-sbom-creator-contact',
    title: 'Missing SBOM Document Creator Contact (Email or URL)',
    severity: 'error',
    category: 'document',
    specRef: 'BSI TR-03183-2 v2.1.0 §5.2.1',
    autoFixable: true,
    summary:
      'The SBOM document MUST identify its creator with an official email address (preferred) or authoritative fallback URL.',
    remediation:
      'Populate metadata.supplier (name + contact email or url) or metadata.authors in CycloneDX 1.6, or CreationInfo.createdBy Organization/Agent with externalIdentifier in SPDX 3.0.1.',
    cyclonedxPath: '$.metadata.supplier / $.metadata.authors',
    spdx3Path: '$.@graph[CreationInfo].createdBy',
  },
  {
    id: 'BSI-DOC-002',
    slug: 'bsi-doc-002-invalid-utc-timestamp',
    title: 'Missing or Non-UTC ISO-8601 Document Timestamp',
    severity: 'error',
    category: 'document',
    specRef: 'BSI TR-03183-2 v2.1.0 §5.2.1',
    autoFixable: true,
    summary:
      'The SBOM compilation timestamp MUST be present and formatted as ISO 8601 / RFC 3339 UTC (ending in Z).',
    remediation:
      'Set metadata.timestamp (CycloneDX) or CreationInfo.created (SPDX 3.0.1) to a valid UTC timestamp such as 2026-11-24T12:00:00Z.',
    cyclonedxPath: '$.metadata.timestamp',
    spdx3Path: '$.@graph[CreationInfo].created',
  },
  {
    id: 'BSI-DOC-003',
    slug: 'bsi-doc-003-missing-sbom-uri',
    title: 'Missing Unique SBOM-URI / Document Identifier',
    severity: 'error',
    category: 'document',
    specRef: 'BSI TR-03183-2 v2.1.0 §5.3.1',
    autoFixable: true,
    summary:
      'Every SBOM document requires a globally unique URI or URN UUID (serialNumber in CycloneDX, spdxId URI in SPDX 3.0.1) for immutable 10-year Annex VII traceability.',
    remediation:
      'Assign a deterministic urn:uuid:<uuid-v4> serialNumber in CycloneDX 1.6 or a unique https://.../spdx/... document spdxId URI in SPDX 3.0.1.',
    cyclonedxPath: '$.serialNumber',
    spdx3Path: '$.@graph[SpdxDocument].spdxId',
  },
  {
    id: 'BSI-DOC-004',
    slug: 'bsi-doc-004-missing-root-product-component',
    title: 'Missing Root Subject Product Component',
    severity: 'error',
    category: 'document',
    specRef: 'BSI TR-03183-2 v2.1.0 §5.2.1 / EU CRA Annex VII §1',
    autoFixable: true,
    summary:
      'The SBOM must declare the primary product with digital elements (root component name, version, and bom-ref) being placed on the EU market.',
    remediation:
      'Define metadata.component with type, bom-ref, name, version, and supplier in CycloneDX 1.6, or rootElement referencing a software_Package in SPDX 3.0.1.',
    cyclonedxPath: '$.metadata.component',
    spdx3Path: '$.@graph[SpdxDocument].rootElement',
  },
  {
    id: 'BSI-DOC-005',
    slug: 'bsi-doc-005-missing-generation-tool-provenance',
    title: 'Missing SBOM Generation Tool Provenance',
    severity: 'warning',
    category: 'document',
    specRef: 'BSI TR-03183-2 v2.1.0 §5.2.1',
    autoFixable: true,
    summary:
      'Recording the SBOM generation/enrichment tool name and version strengthens audit reproducibility under EU CRA Annex VII.',
    remediation:
      'Populate metadata.tools.components[] (CycloneDX 1.6 object schema, not deprecated legacy array) or CreationInfo.createdUsing in SPDX 3.0.1.',
    cyclonedxPath: '$.metadata.tools.components[]',
    spdx3Path: '$.@graph[CreationInfo].createdUsing',
  },
  {
    id: 'BSI-COMP-001',
    slug: 'bsi-comp-001-missing-component-creator-supplier',
    title: 'Component Missing Creator / Supplier Identity',
    severity: 'error',
    category: 'component',
    specRef: 'BSI TR-03183-2 v2.1.0 §5.2.2',
    autoFixable: true,
    summary:
      'Every software component SHALL identify its creator or supplier via name plus an email address or authoritative URL.',
    remediation:
      'Set components[].supplier.name and supplier.url (or supplier.contact[].email), synthesized from registry namespace/PURL metadata when omitted by upstream scanners.',
    cyclonedxPath: '$.components[].supplier',
    spdx3Path: '$.@graph[software_Package].suppliedBy / originatedBy',
  },
  {
    id: 'BSI-COMP-002',
    slug: 'bsi-comp-002-missing-component-name',
    title: 'Component Missing Mandatory Name',
    severity: 'error',
    category: 'component',
    specRef: 'BSI TR-03183-2 v2.1.0 §5.2.2',
    autoFixable: false,
    summary:
      'Every component entry SHALL contain a non-empty component name designated by its creator (or actual filename fallback).',
    remediation:
      'Provide a canonical package or artifact name in components[].name (or software_Package.name in SPDX 3.0.1).',
    cyclonedxPath: '$.components[].name',
    spdx3Path: '$.@graph[software_Package].name',
  },
  {
    id: 'BSI-COMP-003',
    slug: 'bsi-comp-003-missing-component-version',
    title: 'Component Missing Version Identifier',
    severity: 'error',
    category: 'component',
    specRef: 'BSI TR-03183-2 v2.1.0 §5.2.2',
    autoFixable: true,
    summary:
      'Every component SHALL include a version string (SemVer, CalVer, or commit/build tag) to enable deterministic CVE and VEX matching.',
    remediation:
      'Extract exact pinned versions from project lockfiles (package-lock.json, Cargo.lock, go.sum, requirements.txt, pom.xml) or from the component PURL.',
    cyclonedxPath: '$.components[].version',
    spdx3Path: '$.@graph[software_Package].software_packageVersion',
  },
  {
    id: 'BSI-COMP-004',
    slug: 'bsi-comp-004-missing-component-purl-or-cpe',
    title: 'Component Missing Unique Identifier (PURL or CPE)',
    severity: 'error',
    category: 'component',
    specRef: 'BSI TR-03183-2 v2.1.0 §5.2.2',
    autoFixable: true,
    summary:
      'Every component SHALL carry at least one globally unique machine-readable identifier such as a Package URL (purl) or CPE.',
    remediation:
      'Synthesize a standards-compliant purl (e.g. pkg:npm/%40scope/name@1.2.3 or pkg:cargo/serde@1.0.210) from ecosystem, group, name, and version.',
    cyclonedxPath: '$.components[].purl / $.components[].cpe',
    spdx3Path: '$.@graph[software_Package].software_packageUrl',
  },
  {
    id: 'BSI-COMP-005',
    slug: 'bsi-comp-005-malformed-purl-syntax',
    title: 'Malformed Package URL (PURL) Syntax',
    severity: 'error',
    category: 'component',
    specRef: 'BSI TR-03183-2 v2.1.0 §5.2.2 / ECMA-427',
    autoFixable: true,
    summary:
      'Component PURL fails Package URL syntax validation (must follow pkg:<type>/[namespace/]<name>[@version][?qualifiers][#subpath]).',
    remediation:
      'Normalize PURL type to lowercase, percent-encode scoped namespaces (e.g., @scope -> %40scope), and ensure the version matches components[].version.',
    cyclonedxPath: '$.components[].purl',
    spdx3Path: '$.@graph[software_Package].software_packageUrl',
  },
  {
    id: 'BSI-COMP-006',
    slug: 'bsi-comp-006-missing-dependency-graph',
    title: 'Missing Recursive Dependency Graph',
    severity: 'error',
    category: 'dependencies',
    specRef: 'BSI TR-03183-2 v2.1.0 §5.2.2',
    autoFixable: true,
    summary:
      'BSI TR-03183-2 requires recursive dependency resolution down to at least the first component outside the scope of delivery.',
    remediation:
      'Populate the top-level dependencies[] array linking metadata.component.bom-ref to all direct and transitive component bom-refs.',
    cyclonedxPath: '$.dependencies[]',
    spdx3Path: '$.@graph[Relationship(dependsOn)]',
  },
  {
    id: 'BSI-COMP-007',
    slug: 'bsi-comp-007-orphaned-dependency-reference',
    title: 'Broken or Orphaned Dependency Reference',
    severity: 'error',
    category: 'dependencies',
    specRef: 'BSI TR-03183-2 v2.1.0 §5.2.2',
    autoFixable: true,
    summary:
      'One or more dependency edges reference a bom-ref/spdxId that does not exist in components[] or metadata.component.',
    remediation:
      'Prune dangling dependency targets or map them to canonical component bom-refs so automated CRA scanners can traverse the graph without errors.',
    cyclonedxPath: '$.dependencies[].dependsOn[]',
    spdx3Path: '$.@graph[Relationship].to[]',
  },
  {
    id: 'BSI-COMP-008',
    slug: 'bsi-comp-008-missing-component-license',
    title: 'Component Missing License Declaration',
    severity: 'error',
    category: 'licensing',
    specRef: 'BSI TR-03183-2 v2.1.0 §5.2.2 / §5.3.2',
    autoFixable: true,
    summary:
      'BSI TR-03183-2 v2.1.0 requires license information (declared/effective SPDX license expression) for each component.',
    remediation:
      'Enrich missing licenses from lockfile metadata or explicitly record NOASSERTION when upstream license evidence is unavailable.',
    cyclonedxPath: '$.components[].licenses[]',
    spdx3Path: '$.@graph[Relationship(hasDeclaredLicense)]',
  },
  {
    id: 'BSI-COMP-009',
    slug: 'bsi-comp-009-non-spdx-license-identifier',
    title: 'Non-Canonical Free-Text License String',
    severity: 'warning',
    category: 'licensing',
    specRef: 'BSI TR-03183-2 v2.1.0 §5.3.2',
    autoFixable: true,
    summary:
      'Component uses an unstructured license name (e.g. "Apache 2.0", "MIT License", "BSD 3-Clause") instead of an official SPDX License List identifier.',
    remediation:
      'Normalize common license variants to canonical SPDX identifiers (MIT, Apache-2.0, BSD-3-Clause, ISC, MPL-2.0, GPL-3.0-only).',
    cyclonedxPath: '$.components[].licenses[].license.id',
    spdx3Path: '$.@graph[simplelicensing_LicenseExpression].simplelicensing_licenseExpression',
  },
  {
    id: 'BSI-COMP-010',
    slug: 'bsi-comp-010-missing-sha512-hash',
    title: 'Missing Mandatory SHA-512 Hash of Deployable Component',
    severity: 'error',
    category: 'integrity',
    specRef: 'BSI TR-03183-2 v2.1.0 §5.3.2',
    autoFixable: true,
    summary:
      'BSI TR-03183-2 v2.1.0 specifically mandates a SHA-512 cryptographic hash value for deployable components. Having only SHA-256 or no hash fails strict BSI v2.1.0 audits.',
    remediation:
      'Compute real SHA-512 digests from local build artifacts or decode SRI sha512-... integrity hashes from package-lock.json into CycloneDX hashes[{alg:"SHA-512"}] or SPDX 3.0.1 verifiedUsing.',
    cyclonedxPath: '$.components[].hashes[?(@.alg=="SHA-512")]',
    spdx3Path: '$.@graph[software_Package].verifiedUsing[algorithm="sha512"]',
  },
  {
    id: 'BSI-COMP-011',
    slug: 'bsi-comp-011-weak-hash-algorithm',
    title: 'Weak Cryptographic Hash Algorithm (MD5 / SHA-1) Detected',
    severity: 'warning',
    category: 'integrity',
    specRef: 'BSI TR-03183-2 v2.1.0 §5.3.2',
    autoFixable: true,
    summary:
      'Component relies on cryptographically broken MD5 or SHA-1 digests without a strong SHA-512 integrity hash.',
    remediation:
      'Supplement or replace weak MD5/SHA-1 hashes with verified SHA-512 (and optionally SHA-256) hashes.',
    cyclonedxPath: '$.components[].hashes[]',
    spdx3Path: '$.@graph[software_Package].verifiedUsing[]',
  },
  {
    id: 'BSI-COMP-012',
    slug: 'bsi-comp-012-missing-deployable-distribution-uri',
    title: 'Missing Deployable Form URI (Distribution External Reference)',
    severity: 'error',
    category: 'component',
    specRef: 'BSI TR-03183-2 v2.1.0 §5.2.2 / §5.3.2',
    autoFixable: true,
    summary:
      'BSI TR-03183-2 v2.1.0 elevated the deployable form URI to a mandatory check, pointing to the registry tarball, wheel, crate, or binary distribution artifact.',
    remediation:
      'Add an externalReferences entry of type "distribution" (CycloneDX 1.6) or software_downloadLocation (SPDX 3.0.1) derived from lockfile resolved URLs or canonical registry endpoints.',
    cyclonedxPath: '$.components[].externalReferences[?(@.type=="distribution")]',
    spdx3Path: '$.@graph[software_Package].software_downloadLocation',
  },
  {
    id: 'BSI-COMP-013',
    slug: 'bsi-comp-013-missing-source-code-uri',
    title: 'Missing Source Code URI (VCS External Reference)',
    severity: 'warning',
    category: 'component',
    specRef: 'BSI TR-03183-2 v2.1.0 §5.3.2',
    autoFixable: true,
    summary:
      'Components should include a source code URI (VCS repository or source package link) where available to support vulnerability triage and CRA Annex VII review.',
    remediation:
      'Add an externalReferences entry of type "vcs" or "website" in CycloneDX 1.6, or software_sourceInfo / externalRef in SPDX 3.0.1.',
    cyclonedxPath: '$.components[].externalReferences[?(@.type=="vcs")]',
    spdx3Path: '$.@graph[software_Package].software_homePage',
  },
  {
    id: 'BSI-COMP-014',
    slug: 'bsi-comp-014-missing-actual-filename',
    title: 'Missing Actual Component Filename (bsi:component:filename)',
    severity: 'error',
    category: 'component',
    specRef: 'BSI TR-03183-2 v2.1.0 §5.3.2',
    autoFixable: true,
    summary:
      'BSI TR-03183-2 v2.1.0 requires recording the actual deployed filename of each component (mapped in CycloneDX via the property bsi:component:filename).',
    remediation:
      'Populate properties[{name: "bsi:component:filename", value: "<artifact-filename>"}] from distribution URL basenames or local build artifacts.',
    cyclonedxPath: '$.components[].properties[?(@.name=="bsi:component:filename")]',
    spdx3Path: '$.@graph[software_Package].extension / software_File.name',
  },
  {
    id: 'BSI-COMP-015',
    slug: 'bsi-comp-015-missing-bsi-technical-properties',
    title: 'Missing BSI v2.1.0 Technical Classification Properties',
    severity: 'warning',
    category: 'component',
    specRef: 'BSI TR-03183-2 v2.1.0 §5.3.2',
    autoFixable: true,
    summary:
      'BSI TR-03183-2 v2.1.0 defines executable, archive, and structured classification properties for each delivered component.',
    remediation:
      'Add bsi:component:executable, bsi:component:archive, and bsi:component:structured properties inferred deterministically from component type and filename extension.',
    cyclonedxPath: '$.components[].properties[bsi:component:*]',
    spdx3Path: '$.@graph[software_Package].software_primaryPurpose',
  },
  {
    id: 'BSI-COMP-016',
    slug: 'bsi-comp-016-duplicate-bom-ref',
    title: 'Duplicate Component bom-ref / Identifier Collision',
    severity: 'error',
    category: 'component',
    specRef: 'BSI TR-03183-2 v2.1.0 §5.2.2',
    autoFixable: true,
    summary:
      'Two or more components share an identical bom-ref or SPDX element ID, causing ambiguous dependency edges and corrupted VEX targeting.',
    remediation:
      'Deduplicate identical components or disambiguate colliding bom-refs deterministically using PURL + version + index suffix.',
    cyclonedxPath: '$.components[].bom-ref',
    spdx3Path: '$.@graph[].spdxId',
  },
  {
    id: 'CRA-001',
    slug: 'cra-001-missing-top-level-dependency-coverage',
    title: 'Root Component Declares Zero Direct Dependencies',
    severity: 'error',
    category: 'dependencies',
    specRef: 'EU CRA Regulation (EU) 2024/2847 Annex I Part II §1',
    autoFixable: true,
    summary:
      'EU CRA requires manufacturers to identify and document at least the top-level dependencies of the product with digital elements.',
    remediation:
      'Ensure the root product bom-ref is present in dependencies[] with its direct components listed under dependsOn[].',
    cyclonedxPath: '$.dependencies[?(@.ref==metadata.component.bom-ref)]',
    spdx3Path: '$.@graph[Relationship(from=rootElement, relationshipType=dependsOn)]',
  },
  {
    id: 'CRA-002',
    slug: 'cra-002-missing-support-period-metadata',
    title: 'Missing EU CRA Support Period Declaration',
    severity: 'warning',
    category: 'cra-readiness',
    specRef: 'EU CRA Art. 13(8) & Annex VII §4',
    autoFixable: true,
    summary:
      'Manufacturers must determine and document the product support period (minimum 5 years unless expected lifetime is shorter) in technical documentation.',
    remediation:
      'Record cra:support-period-end (ISO date) in metadata.properties / root component properties and include the rationale in your Annex VII Technical Documentation bundle.',
    cyclonedxPath: '$.metadata.properties[?(@.name=="cra:support-period-end")]',
    spdx3Path: '$.@graph[software_Package].software_supportLevel / validUntilTime',
  },
  {
    id: 'CRA-003',
    slug: 'cra-003-missing-cvd-security-contact',
    title: 'Missing Coordinated Vulnerability Disclosure (CVD) Security Contact',
    severity: 'warning',
    category: 'cra-readiness',
    specRef: 'EU CRA Art. 14 & Annex I Part II §5',
    autoFixable: true,
    summary:
      'EU CRA mandates a clear point of contact for coordinated vulnerability disclosure so researchers and CSIRTs can report flaws within the 24-hour ENISA SRP timeline.',
    remediation:
      'Add a security-contact external reference (mailto:security@... or https://.../.well-known/security.txt) on metadata.component.',
    cyclonedxPath: '$.metadata.component.externalReferences[?(@.type=="security-contact")]',
    spdx3Path: '$.@graph[software_Package].externalRef[externalRefType="securityOther"]',
  },
  {
    id: 'CRA-004',
    slug: 'cra-004-unmitigated-kev-or-critical-cve',
    title: 'Unmitigated CISA KEV / Critical Vulnerability Without VEX Justification',
    severity: 'error',
    category: 'vulnerability',
    specRef: 'EU CRA Art. 14(1) & Annex I Part I §2(a)',
    autoFixable: false,
    summary:
      'Offline vulnerability matching detected a Known Exploited Vulnerability (CISA KEV) or critical CVE on a shipped component without an accompanying OpenVEX/CSAF not_affected or fixed statement.',
    remediation:
      'Patch the component to its fixed version immediately, or generate a signed OpenVEX / CSAF 2.0 VEX statement documenting why the vulnerable code path is not reachable, and prepare an ENISA SRP 24h Early Warning if actively exploited.',
    cyclonedxPath: '$.vulnerabilities[] / external OpenVEX',
    spdx3Path: '$.@graph[security_VexAffectedVulnAssessmentRelationship]',
  },
] as const;

export const RULE_BY_ID: ReadonlyMap<string, ComplianceRule> = new Map(
  BSI_CRA_RULES.map((rule) => [rule.id, rule]),
);
