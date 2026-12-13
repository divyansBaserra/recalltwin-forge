export type LotStatus = 'CLEARED' | 'AT_RISK' | 'QUARANTINED';

export type RegulatedStandard =
  | 'PCI_DSS_4_0'
  | 'SOC2_TYPE_II'
  | 'ISO_27001'
  | 'FDA_21_CFR_820'
  | 'ISO_26262'
  | 'AS9100';

export type ActionPriority = 'HIGH' | 'MEDIUM' | 'LOW';

export type FdaRecallClass = 'CLASS_I' | 'CLASS_II' | 'CLASS_III';

export type NcrDisposition = 'HOLD_PENDING_MRB' | 'REWORK' | 'SCRAP' | 'RETURN_TO_VENDOR_SCAR';

export type ArtifactKind = 'JIRA_ISSUE' | 'CONFLUENCE_SOP' | 'ATLASSIAN_GOAL';

export type GraphRelation =
  | 'SUPPLIES'
  | 'INSTALLED_IN'
  | 'GOVERNED_BY_SOP'
  | 'TRACKED_IN_JIRA'
  | 'BLOCKS_GOAL';

export interface Supplier {
  id: string;
  name: string;
  tier: 'TIER_1' | 'TIER_2';
  region: string;
  riskRating: number;
  maxWeeklyCapacityUnits?: number;
  backupSupplierId?: string;
}

export interface ComponentLot {
  id: string;
  lotCode: string;
  partNumber: string;
  partName: string;
  supplierId: string;
  firmwareVersion?: string;
  status: LotStatus;
  unitCount: number;
  unitCostUsd: number;
}

export interface Assembly {
  id: string;
  name: string;
  productLine: string;
  regulatedStandard: RegulatedStandard;
  slaPenaltyPerDayUsd: number;
  lotIds: string[];
}

export interface LinkedArtifact {
  id: string;
  kind: ArtifactKind;
  externalKey: string;
  title: string;
  ownerAccountId?: string;
  ownerName?: string;
  status?: string;
  url?: string;
}

export interface LotEdge {
  sourceId: string;
  targetId: string;
  relation: GraphRelation;
}

export interface GraphNodeView {
  id: string;
  label: string;
  category: 'SUPPLIER' | 'LOT' | 'ASSEMBLY' | 'JIRA_ISSUE' | 'CONFLUENCE_SOP' | 'ATLASSIAN_GOAL';
  status: string;
  hop: number;
}

export interface BlastRadiusInput {
  rootId: string;
  suppliers: Supplier[];
  lots: ComponentLot[];
  assemblies: Assembly[];
  artifacts: LinkedArtifact[];
  edges: LotEdge[];
  maxHops?: number;
}

export interface BlastRadiusResult {
  rootId: string;
  affectedLots: ComponentLot[];
  affectedAssemblies: Assembly[];
  affectedArtifacts: LinkedArtifact[];
  containmentRiskScore: number;
  actionPriority: ActionPriority;
  fdaRecallClass: FdaRecallClass;
  rippleIndex: number;
  unitsAtRisk: number;
  dailySlaExposureUsd: number;
  estimatedRecallCostUsd: number;
  recommendedAction: string;
  graphNodes: GraphNodeView[];
  graphEdges: LotEdge[];
  truncated: boolean;
  truncationReason?: string;
}

export interface SimulationOptions {
  scenario: 'QUARANTINE_NOW' | 'DELAYED_RECALL' | 'REROUTE_BACKUP';
  targetLotId: string;
  delayDays?: number;
  containmentScopePct?: number;
}

export interface SimulationDelta {
  scenario: SimulationOptions['scenario'];
  targetLotId: string;
  baselineExposureUsd: number;
  simulatedExposureUsd: number;
  savingsUsd: number;
  exposureReductionPct: number;
  backupSupplierName?: string;
  capacityCoveragePct: number;
  recommendedDisposition: NcrDisposition;
  summary: string;
}

export interface SmeCandidate {
  accountId: string;
  displayName: string;
  teamName: string;
  activeJiraCount: number;
  domainMatchScore: number;
}

export interface RankedSme extends SmeCandidate {
  suitabilityScore: number;
  rationale: string;
}

export interface FmeaTelemetry {
  severityScore: number;
  occurrenceScore: number;
  detectionScore: number;
  rpn: number;
  spofRiskPct: number;
  hasQualifiedBackup: boolean;
  bufferHours: number;
  capacityShortfallUnits: number;
}

export interface ExposureCurvePoint {
  day: number;
  rerouteUsd: number;
  quarantineUsd: number;
  delayedUsd: number;
  componentScrapUsd: number;
  wipLineHoldUsd: number;
  fieldEscapeUsd: number;
}

export interface AuditReadinessItem {
  gate: string;
  label: string;
  passed: boolean;
  remediation: string;
}

export interface SiblingCorrelation {
  lotId: string;
  lotCode: string;
  partName: string;
  status: LotStatus;
  matchReason: 'SHARED_FIRMWARE' | 'SAME_FOUNDRY' | 'SHARED_ASSEMBLY';
  contaminationProbabilityPct: number;
  sharedSignals: string[];
}

export interface PrecisionRecallTelemetry {
  lotId: string;
  lotCode: string;
  fmea: FmeaTelemetry;
  exposureCurve: ExposureCurvePoint[];
  breakevenDelayDay: number;
  readinessPct: number;
  readinessItems: AuditReadinessItem[];
  siblingCorrelations: SiblingCorrelation[];
}

export type PackageIdentityKind = 'PURL' | 'LEGACY_COMPONENT';

export type RegistryTrustLevel =
  | 'UNKNOWN'
  | 'CLAIMED_PRIVATE'
  | 'CLAIMED_PUBLIC'
  | 'VERIFIED_PUBLIC';

export type SupportedPurlEcosystem =
  | 'npm'
  | 'pypi'
  | 'maven'
  | 'golang'
  | 'nuget'
  | 'cargo'
  | 'oci';

export interface PackageIdentityRecord {
  lotId: string;
  projectKey: string;
  identityKind: PackageIdentityKind;
  artifactKeySha256: string;
  canonicalArtifactIdentity: string;
  canonicalPurl: string | null;
  rawPurl: string | null;
  ecosystem: string;
  namespace: string | null;
  packageName: string;
  versionString: string | null;
  registryOrigin: string;
  registryTrust: RegistryTrustLevel;
  digestAlg: string | null;
  digestHex: string | null;
  qualifiersJson: string | null;
  registryAlias: string | null;
}

export interface NormalizedPackageIdentityInput {
  identityKind: PackageIdentityKind;
  artifactKeySha256: string;
  canonicalArtifactIdentity: string;
  canonicalPurl: string | null;
  rawPurl: string | null;
  ecosystem: string;
  namespace: string | null;
  packageName: string;
  versionString: string | null;
  registryOrigin: string;
  registryTrust: RegistryTrustLevel;
  digestAlg: string | null;
  digestHex: string | null;
  qualifiersJson: string | null;
  registryAlias: string | null;
}

export type LotIdentityResolution =
  | 'CREATED'
  | 'REUSED_EXISTING'
  | 'CONCURRENT_WINNER'
  | 'RECONCILED_PARTIAL';

export interface LotWithIdentityResult {
  lot: ComponentLot;
  identity: PackageIdentityRecord;
  resolution: LotIdentityResolution;
}

export type SbomLifecycleState = 'RECEIVED' | 'PROCESSING' | 'COMPLETED' | 'PARTIAL' | 'FAILED';

export interface SbomDocumentRecord {
  id: string;
  projectKey: string;
  bomFormat: 'CycloneDX';
  specVersion: '1.4' | '1.5' | '1.6';
  serialNumber: string | null;
  bomVersion: number;
  payloadSha256: string;
  lifecycleState: SbomLifecycleState;
  componentCount: number;
  edgeCount: number;
  errorSummary: string | null;
  ingestedBy: string;
  createdAt: string;
  updatedAt: string;
}

export interface SbomComponentMembershipRecord {
  membershipKey: string;
  projectKey: string;
  sbomId: string;
  lotId: string;
  bomRef: string | null;
  componentRole: 'ROOT' | 'COMPONENT';
  componentType: string;
  rawPurl: string | null;
}

export interface EdgeEvidenceRecord {
  evidenceKey: string;
  projectKey: string;
  edgeKey: string;
  sbomId: string;
  sourceId: string;
  targetId: string;
  relation: GraphRelation;
  observedAt: string;
}

export type VulnerabilitySeverity =
  | 'CRITICAL'
  | 'HIGH'
  | 'MEDIUM'
  | 'LOW'
  | 'INFO'
  | 'NONE'
  | 'UNKNOWN';

export type ApplicabilityStatus = 'AFFECTED' | 'NOT_AFFECTED' | 'FIXED' | 'UNKNOWN';

export type MatchConfidence =
  | 'EXACT_PURL_VERSION'
  | 'BOM_REF_AFFECTS'
  | 'RANGE_EVALUATED'
  | 'UNVERIFIED_CLAIM'
  | 'INSUFFICIENT_DATA';

export type FindingEvidenceSource =
  | 'CYCLONEDX_VULNERABILITIES'
  | 'CYCLONEDX_VEX'
  | 'WEBHOOK_ALERT'
  | 'MANUAL_TRIAGE';

export type FixProvenance =
  | 'VERIFIED_ADVISORY_FIELD'
  | 'UNVERIFIED_RECOMMENDATION'
  | 'NONE';

export type CycloneDxAnalysisState =
  | 'resolved'
  | 'resolved_with_pedigree'
  | 'exploitable'
  | 'in_triage'
  | 'false_positive'
  | 'not_affected';

export interface AdvisoryRating {
  severity: VulnerabilitySeverity;
  score: number | null;
  method: string | null;
  vector: string | null;
  sourceName: string | null;
}

export interface AdvisoryReference {
  id: string | null;
  url: string | null;
  sourceName: string | null;
}

export interface CycloneDxAffectVersion {
  version: string | null;
  range: string | null;
  status: 'affected' | 'unaffected' | 'unknown' | null;
}

export interface AdvisoryRecord {
  id: string;
  projectKey: string;
  advisoryKeySha256: string;
  sourceName: string;
  primaryId: string;
  sourceUrl: string | null;
  aliasesJson: string | null;
  primarySeverity: VulnerabilitySeverity;
  cvssVersion: string | null;
  cvssScore: number | null;
  cvssVector: string | null;
  ratingsJson: string | null;
  cwesJson: string | null;
  summary: string | null;
  description: string | null;
  referencesJson: string | null;
  recommendationText: string | null;
  publishedAt: string | null;
  updatedAt: string | null;
  ingestedUpdatedAt: string;
}

export interface PackageFindingRecord {
  id: string;
  projectKey: string;
  lotId: string;
  advisoryId: string;
  applicabilityStatus: ApplicabilityStatus;
  matchConfidence: MatchConfidence;
  evidenceSource: FindingEvidenceSource;
  analysisState: CycloneDxAnalysisState | null;
  analysisJustification: string | null;
  analysisDetail: string | null;
  affectedRangeRaw: string | null;
  fixedVersion: string | null;
  fixProvenance: FixProvenance;
  recommendedUpgrade: string | null;
  sourceSbomId: string | null;
  createdBy: string;
  updatedBy: string;
  createdAt: string;
  updatedAt: string;
}

export interface FindingObservationRecord {
  observationKey: string;
  projectKey: string;
  findingId: string;
  sbomId: string;
  lotId: string;
  advisoryId: string;
  applicabilityStatus: ApplicabilityStatus;
  matchConfidence: MatchConfidence;
  analysisState: CycloneDxAnalysisState | null;
  affectedRangeRaw: string | null;
  fixedVersion: string | null;
  fixProvenance: FixProvenance;
  observedAt: string;
}

export interface VulnerabilityGatePolicy {
  mode: 'ADVISORY_WARNING' | 'ENFORCE_POLICY';
  blockOnAffectedSeverities: VulnerabilitySeverity[];
  blockOnUnknownApplicability: boolean;
}

export type ReleaseGateDisplayStatus = 'CLEARED' | 'BLOCKED' | 'INDETERMINATE' | 'UNAVAILABLE';

export interface IssueReleaseGateEvaluation {
  status: ReleaseGateDisplayStatus;
  reason: string | null;
  warnings: string[];
  vulnerabilityCounts: {
    affected: number;
    unknown: number;
    fixed: number;
    notAffected: number;
  };
  findingsTruncated: boolean;
  policyMode: 'ADVISORY_WARNING' | 'ENFORCE_POLICY';
  policyCorrupt: boolean;
  policyError?: string;
}
