import type {
  Assembly,
  AuditReadinessItem,
  BlastRadiusInput,
  BlastRadiusResult,
  ComponentLot,
  ExposureCurvePoint,
  FmeaTelemetry,
  GraphNodeView,
  LinkedArtifact,
  LotEdge,
  PrecisionRecallTelemetry,
  RankedSme,
  SiblingCorrelation,
  SimulationDelta,
  Supplier,
} from '../../../src/domain/types';

export type {
  Assembly,
  AuditReadinessItem,
  BlastRadiusInput,
  BlastRadiusResult,
  ComponentLot,
  ExposureCurvePoint,
  FmeaTelemetry,
  GraphNodeView,
  LinkedArtifact,
  LotEdge,
  PrecisionRecallTelemetry,
  RankedSme,
  SiblingCorrelation,
  SimulationDelta,
  Supplier,
};

export interface TwgContextSnapshot {
  source: 'TEAMWORK_GRAPH' | 'JIRA_FALLBACK';
  userTeams: Array<{ id: string; displayName: string }>;
  userGoalsCount: number;
  assignedWorkItemsCount: number;
  rankedSmes: RankedSme[];
  connectorConnected: boolean;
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

export interface WorkflowGateStatus {
  validatorKey: string;
  projectAccessible: boolean;
  statusCount: number;
  verifiedRuntimeCheck: boolean;
}

export interface DashboardState {
  projectKey?: string;
  issueKey?: string;
  issueLinked?: boolean;
  linkedLotId?: string;
  suggestedLotId?: string;
  suggestedLotCode?: string;
  dataset: BlastRadiusInput;
  blast: BlastRadiusResult | null;
  auditEvents: AuditEventRow[];
  auditTotalCount?: number;
  auditHasMore?: boolean;
  workflowGateStatus?: WorkflowGateStatus;
  twg: TwgContextSnapshot;
}
