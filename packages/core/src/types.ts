export type SbomFormat =
  | 'cyclonedx-1.4'
  | 'cyclonedx-1.5'
  | 'cyclonedx-1.6'
  | 'spdx-2.3'
  | 'spdx-3.0.1'
  | 'unknown';

export type ComplianceProfile = 'bsi-tr-03183-2-v2.1' | 'eu-cra' | 'ntia-min';

export type RuleSeverity = 'error' | 'warning' | 'info';

export type RuleCategory =
  | 'format'
  | 'document'
  | 'component'
  | 'integrity'
  | 'dependencies'
  | 'licensing'
  | 'cra-readiness'
  | 'vulnerability';

export interface ComplianceRule {
  id: string;
  slug: string;
  title: string;
  severity: RuleSeverity;
  category: RuleCategory;
  specRef: string;
  autoFixable: boolean;
  summary: string;
  remediation: string;
  cyclonedxPath: string;
  spdx3Path: string;
}

export interface HashEntry {
  alg: string;
  content: string;
}

export interface ExternalRef {
  type: string;
  url: string;
  comment?: string;
}

export interface PropertyEntry {
  name: string;
  value: string;
}

export interface CanonicalContact {
  name?: string;
  email?: string;
  url?: string;
}

export interface CanonicalComponent {
  bomRef: string;
  type: string;
  name: string;
  version: string;
  group?: string;
  purl?: string;
  cpe?: string;
  supplier?: CanonicalContact;
  author?: string;
  licenses: string[];
  hashes: HashEntry[];
  externalReferences: ExternalRef[];
  properties: PropertyEntry[];
  description?: string;
  scope?: 'required' | 'optional' | 'excluded';
}

export interface CanonicalDependency {
  ref: string;
  dependsOn: string[];
}

export interface CanonicalTool {
  vendor?: string;
  name: string;
  version?: string;
}

export interface CanonicalSbom {
  sourceFormat: SbomFormat;
  specVersion: string;
  serialNumber?: string;
  version?: number;
  timestamp?: string;
  creator?: CanonicalContact;
  tools: CanonicalTool[];
  rootComponent?: CanonicalComponent;
  components: CanonicalComponent[];
  dependencies: CanonicalDependency[];
  supportPeriodEnd?: string;
  securityContact?: string;
  raw?: unknown;
}

export interface ValidationFinding {
  ruleId: string;
  severity: RuleSeverity;
  category: RuleCategory;
  specRef: string;
  message: string;
  componentRef?: string;
  componentName?: string;
  fieldPath?: string;
  autoFixable: boolean;
  remediation: string;
}

export interface ValidationReport {
  sourceFormat: SbomFormat;
  profile: ComplianceProfile;
  compliant: boolean;
  score: number;
  componentCount: number;
  dependencyEdgeCount: number;
  summary: {
    errors: number;
    warnings: number;
    infos: number;
    autoFixableCount: number;
    passedRules: number;
    totalRulesEvaluated: number;
  };
  findings: ValidationFinding[];
  kevMatches: KevMatch[];
  evaluatedAt: string;
}

export interface HealOptions {
  supplierName?: string;
  supplierEmail?: string;
  supplierUrl?: string;
  productName?: string;
  productVersion?: string;
  supportPeriodYears?: number;
  securityContact?: string;
  lockfileContent?: string;
  lockfileType?: LockfileType;
  artifactHashes?: Record<string, string>;
  synthesizePlaceholderSha512?: boolean;
  targetFormat?: 'cyclonedx-1.6' | 'spdx-3.0.1';
}

export type LockfileType =
  | 'package-lock'
  | 'cargo-lock'
  | 'go-sum'
  | 'requirements-txt'
  | 'pom-xml'
  | 'auto';

export interface LockfilePackage {
  name: string;
  version: string;
  ecosystem: 'npm' | 'cargo' | 'golang' | 'pypi' | 'maven';
  purl: string;
  resolvedUrl?: string;
  integrity?: string;
  sha512Hex?: string;
  sha256Hex?: string;
  license?: string;
}

export interface HealAction {
  ruleId: string;
  componentRef?: string;
  action: string;
  before?: string;
  after: string;
}

export interface HealResult {
  beforeReport: ValidationReport;
  afterReport: ValidationReport;
  healedCanonical: CanonicalSbom;
  healedJson: string;
  targetFormat: 'cyclonedx-1.6' | 'spdx-3.0.1';
  actions: HealAction[];
  lockfileMatchedCount: number;
}

export interface KevEntry {
  cveId: string;
  ghsaId?: string;
  ecosystem: 'npm' | 'cargo' | 'golang' | 'pypi' | 'maven' | 'generic' | 'c-cpp';
  packageName: string;
  affectedRange: string;
  fixedVersion?: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM';
  cvss: number;
  cisaKev: boolean;
  dateAdded: string;
  summary: string;
  recommendedAction: string;
}

export interface KevMatch {
  entry: KevEntry;
  componentRef: string;
  componentName: string;
  componentVersion: string;
  purl?: string;
  vexStatus?: VexStatus;
}

export type VexStatus =
  | 'not_affected'
  | 'affected'
  | 'fixed'
  | 'under_investigation';

export type VexJustification =
  | 'component_not_present'
  | 'vulnerable_code_not_present'
  | 'vulnerable_code_not_in_execute_path'
  | 'vulnerable_code_cannot_be_controlled_by_adversary'
  | 'inline_mitigations_already_exist';

export interface VexStatementInput {
  cveId: string;
  componentRef?: string;
  purl?: string;
  status: VexStatus;
  justification?: VexJustification;
  impactStatement?: string;
  actionStatement?: string;
}

export interface AnnexViiMetadata {
  manufacturerName: string;
  manufacturerAddress: string;
  manufacturerEmail: string;
  manufacturerWebsite?: string;
  productName: string;
  productVersion: string;
  productCategory: 'default' | 'important-class-i' | 'important-class-ii' | 'critical';
  intendedPurpose: string;
  supportPeriodMonths: number;
  cvdPolicyUrl: string;
  securityContactEmail: string;
  harmonizedStandards?: string[];
  riskAssessmentSummary?: string;
  signatoryName?: string;
  signatoryTitle?: string;
  signingPrivateKeyHex?: string;
  vexStatements?: VexStatementInput[];
}

export interface AnnexViiBundleResult {
  zipBytes: Uint8Array;
  fileName: string;
  manifestJson: string;
  signatureHex: string;
  publicKeyHex: string;
  files: Array<{ path: string; sha256: string; sizeBytes: number }>;
  retentionUntilIso: string;
}

export interface BundleVerificationResult {
  valid: boolean;
  signatureValid: boolean;
  filesChecked: number;
  mismatchedFiles: string[];
  missingFiles: string[];
  publicKeyHex?: string;
  signedAt?: string;
  retentionUntilIso?: string;
  errors: string[];
}

export type EnisaSrpStage = '24h-early-warning' | '72h-notification' | '14d-final-report';

export interface EnisaSrpInput {
  stage: EnisaSrpStage;
  notificationType: 'actively-exploited-vulnerability' | 'severe-incident';
  manufacturerName: string;
  manufacturerAddress: string;
  assignedRepresentativeName: string;
  assignedRepresentativeEmail: string;
  assignedRepresentativePhone?: string;
  euMemberState: string;
  coordinatorCsirt: string;
  productName: string;
  productVersion: string;
  productCategory: 'default' | 'important-class-i' | 'important-class-ii' | 'critical';
  awarenessTimestampIso: string;
  cveIds: string[];
  affectedComponents: string[];
  cvssScore?: number;
  exploitationEvidence: string;
  affectedMemberStates: string[];
  mitigationOrPatchStatus: string;
  userGuidanceUrl?: string;
  patchReleaseTimestampIso?: string;
  rootCauseSummary?: string;
}

export interface EnisaSrpDossier {
  stage: EnisaSrpStage;
  deadlineIso: string;
  generatedAtIso: string;
  portalUrl: string;
  sections: Array<{
    sectionNumber: number;
    sectionTitle: string;
    fields: Array<{
      fieldCode: string;
      label: string;
      value: string;
      required: boolean;
      portalHint: string;
    }>;
  }>;
  markdown: string;
  json: string;
}

export type LicenseTier = 'free' | 'team-pro' | 'org-airgapped';

export interface LicensePayload {
  v: 1;
  kid: string;
  tier: Exclude<LicenseTier, 'free'>;
  sub: string;
  org?: string;
  iat: number;
  exp: number;
  orderId?: string;
  seats?: number;
}

export interface LicenseVerificationResult {
  valid: boolean;
  tier: LicenseTier;
  payload?: LicensePayload;
  expired?: boolean;
  reason?: string;
}
