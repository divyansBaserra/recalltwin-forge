import type {
  AdvisoryRecord,
  ApplicabilityStatus,
  Assembly,
  AuditReadinessItem,
  BlastRadiusInput,
  BlastRadiusResult,
  ComponentLot,
  EdgeEvidenceRecord,
  ExposureCurvePoint,
  FindingEvidenceSource,
  FindingObservationRecord,
  FixProvenance,
  FmeaTelemetry,
  GraphNodeView,
  IssueReleaseGateEvaluation,
  LinkedArtifact,
  LotEdge,
  MatchConfidence,
  PackageFindingRecord,
  PackageIdentityRecord,
  PrecisionRecallTelemetry,
  RankedSme,
  RegistryTrustLevel,
  ReleaseGateDisplayStatus,
  SbomComponentMembershipRecord,
  SbomDocumentRecord,
  SbomLifecycleState,
  SiblingCorrelation,
  SimulationDelta,
  Supplier,
  VulnerabilityGatePolicy,
  VulnerabilitySeverity,
} from '../../../src/domain/types';

export type {
  AdvisoryRecord,
  ApplicabilityStatus,
  Assembly,
  AuditReadinessItem,
  BlastRadiusInput,
  BlastRadiusResult,
  ComponentLot,
  EdgeEvidenceRecord,
  ExposureCurvePoint,
  FindingEvidenceSource,
  FindingObservationRecord,
  FixProvenance,
  FmeaTelemetry,
  GraphNodeView,
  IssueReleaseGateEvaluation,
  LinkedArtifact,
  LotEdge,
  MatchConfidence,
  PackageFindingRecord,
  PackageIdentityRecord,
  PrecisionRecallTelemetry,
  RankedSme,
  RegistryTrustLevel,
  ReleaseGateDisplayStatus,
  SbomComponentMembershipRecord,
  SbomDocumentRecord,
  SbomLifecycleState,
  SiblingCorrelation,
  SimulationDelta,
  Supplier,
  VulnerabilityGatePolicy,
  VulnerabilitySeverity,
};

export type TwgSyncHealth = 'DISCONNECTED' | 'DISABLED' | 'SYNCED' | 'PARTIAL' | 'FAILED';

export interface TwgContextSnapshot {
  source: 'TEAMWORK_GRAPH' | 'JIRA_FALLBACK';
  userTeams: Array<{ id: string; displayName: string }>;
  userGoalsCount: number;
  assignedWorkItemsCount: number;
  rankedSmes: RankedSme[];
  connectorConnected: boolean;
  syncHealth?: TwgSyncHealth;
  lastSyncSummary: string | null;
  diagnosticNote?: string;
}

export interface AuditEventRow {
  id: string;
  lot_id: string;
  actor_account_id: string;
  action_type: string;
  detail: string;
  created_at: string;
}

export type JiraProjectStyle = 'team-managed' | 'company-managed' | 'unknown';

export interface WorkflowGateStatus {
  validatorKey: string;
  projectAccessible: boolean;
  statusCount: number;
  projectStyle?: JiraProjectStyle;
  verifiedRuntimeCheck: boolean;
  lastVerifiedAt?: string | null;
  verificationReason?: 'INVALIDATED_BY_CONFIG' | 'STALE_AGE' | 'TEAM_MANAGED' | 'POLICY_CORRUPT' | 'NOT_VERIFIED' | null;
}

export interface DashboardState {
  projectKey?: string;
  issueKey?: string;
  issueLinked?: boolean;
  linkedLotId?: string;
  suggestedLotId?: string;
  suggestedLotCode?: string;
  dataset: BlastRadiusInput;
  packageIdentities?: PackageIdentityRecord[];
  sbomDocuments?: SbomDocumentRecord[];
  sbomComponents?: SbomComponentMembershipRecord[];
  edgeEvidence?: EdgeEvidenceRecord[];
  advisories?: AdvisoryRecord[];
  packageFindings?: PackageFindingRecord[];
  findingsTruncated?: boolean;
  findingObservations?: FindingObservationRecord[];
  vulnerabilityPolicy?: VulnerabilityGatePolicy;
  vulnerabilityPolicyCorrupt?: boolean;
  vulnerabilityPolicyError?: string;
  releaseGateEvaluation?: IssueReleaseGateEvaluation;
  blast: BlastRadiusResult | null;
  auditEvents: AuditEventRow[];
  auditTotalCount?: number;
  auditHasMore?: boolean;
  workflowGateStatus?: WorkflowGateStatus;
  twg: TwgContextSnapshot;
}
