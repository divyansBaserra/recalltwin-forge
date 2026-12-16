import { buildPackageTrackingTaskTemplate } from '../domain/jiraIssueTemplates';
import { Assembly, ComponentLot, LinkedArtifact, LotEdge, Supplier } from '../domain/types';
import { assertNonEmptyText, normalizeProjectKey, ValidationError } from '../domain/validation';
import {
  clearWorkspaceRecords,
  loadGraphDataset,
  recordAuditEvent,
  upsertArtifact,
  upsertAssembly,
  upsertEdge,
  upsertLot,
  upsertSupplier,
} from '../storage/repository';
import { ensureSchema } from '../storage/schema';
import { createCapaJiraIssue, scanProjectJiraIssues } from './atlassianSync';
import { requireJiraProjectPermission, verifyJiraIssueTarget } from './jiraAuth';
import { syncLotsToTeamworkGraph } from './twgService';

const DEMO_SUPPLIERS: Supplier[] = [
  { id: 'sup-apex', name: 'npm Upstream Registry', tier: 'TIER_1', region: 'us-east-1', riskRating: 82, backupSupplierId: 'sup-nordic', maxWeeklyCapacityUnits: 450 },
  { id: 'sup-nordic', name: 'Internal Artifact Mirror', tier: 'TIER_1', region: 'eu-central-1', riskRating: 18, maxWeeklyCapacityUnits: 1200 },
  { id: 'sup-kanto', name: 'PyPI Cloud SDK Registry', tier: 'TIER_2', region: 'ap-northeast-1', riskRating: 54, backupSupplierId: 'sup-nordic', maxWeeklyCapacityUnits: 700 },
];

const DEMO_LOTS: ComponentLot[] = [
  {
    id: 'lot-402',
    lotCode: 'REL-2610-402B',
    partNumber: '@acme/auth-jwt',
    partName: 'JWT Signature Verification SDK',
    supplierId: 'sup-apex',
    firmwareVersion: 'v4.2.1',
    status: 'QUARANTINED',
    unitCount: 420,
    unitCostUsd: 145,
  },
  {
    id: 'lot-409',
    lotCode: 'REL-2610-409A',
    partNumber: '@acme/session-worker',
    partName: 'OAuth Session Refresh Worker',
    supplierId: 'sup-apex',
    firmwareVersion: 'v4.2.2',
    status: 'AT_RISK',
    unitCount: 280,
    unitCostUsd: 145,
  },
  {
    id: 'lot-511',
    lotCode: 'REL-2609-511C',
    partNumber: '@edge/tls-ingress',
    partName: 'TLS 1.3 Mutual-Auth Ingress Router',
    supplierId: 'sup-kanto',
    firmwareVersion: 'v2.4.0',
    status: 'CLEARED',
    unitCount: 600,
    unitCostUsd: 85,
  },
  {
    id: 'lot-604',
    lotCode: 'REL-2609-604D',
    partNumber: '@pay/webhook-signer',
    partName: 'HMAC Webhook Payload Signer',
    supplierId: 'sup-kanto',
    firmwareVersion: 'v1.9.0',
    status: 'AT_RISK',
    unitCount: 190,
    unitCostUsd: 210,
  },
];

const DEMO_ASSEMBLIES: Assembly[] = [
  {
    id: 'asm-cardio',
    name: 'Checkout & Billing API',
    productLine: 'Payments Platform',
    regulatedStandard: 'PCI_DSS_4_0',
    slaPenaltyPerDayUsd: 18500,
    lotIds: ['lot-402', 'lot-511'],
  },
  {
    id: 'asm-telemetry',
    name: 'Enterprise SSO Gateway',
    productLine: 'Identity & Access',
    regulatedStandard: 'SOC2_TYPE_II',
    slaPenaltyPerDayUsd: 9200,
    lotIds: ['lot-409', 'lot-511'],
  },
  {
    id: 'asm-ecu',
    name: 'Merchant Settlement Engine',
    productLine: 'Ledger Infrastructure',
    regulatedStandard: 'ISO_27001',
    slaPenaltyPerDayUsd: 24000,
    lotIds: ['lot-409', 'lot-604'],
  },
];

const DEMO_EDGES: LotEdge[] = [
  { sourceId: 'sup-apex', targetId: 'lot-402', relation: 'SUPPLIES' },
  { sourceId: 'sup-apex', targetId: 'lot-409', relation: 'SUPPLIES' },
  { sourceId: 'sup-kanto', targetId: 'lot-511', relation: 'SUPPLIES' },
  { sourceId: 'sup-kanto', targetId: 'lot-604', relation: 'SUPPLIES' },
  { sourceId: 'lot-402', targetId: 'asm-cardio', relation: 'INSTALLED_IN' },
  { sourceId: 'lot-511', targetId: 'asm-cardio', relation: 'INSTALLED_IN' },
  { sourceId: 'lot-409', targetId: 'asm-telemetry', relation: 'INSTALLED_IN' },
  { sourceId: 'lot-511', targetId: 'asm-telemetry', relation: 'INSTALLED_IN' },
  { sourceId: 'lot-409', targetId: 'asm-ecu', relation: 'INSTALLED_IN' },
  { sourceId: 'lot-604', targetId: 'asm-ecu', relation: 'INSTALLED_IN' },
  { sourceId: 'asm-cardio', targetId: 'art-sop-8d', relation: 'GOVERNED_BY_SOP' },
  { sourceId: 'asm-ecu', targetId: 'art-sop-iso', relation: 'GOVERNED_BY_SOP' },
  { sourceId: 'asm-cardio', targetId: 'art-goal-q4', relation: 'BLOCKS_GOAL' },
  { sourceId: 'asm-ecu', targetId: 'art-goal-ev', relation: 'BLOCKS_GOAL' },
];

function scopeNodeId(id: string, prefix: string): string {
  return prefix ? `${prefix}-${id}` : id;
}

export async function seedRecallScenario(params: {
  actorAccountId: string;
  projectKey?: string;
  issueKey?: string;
  confirmReset?: boolean;
  confirmProjectKey?: string;
}): Promise<{
  seededLots: number;
  createdIssueKey: string | null;
  twgSyncMessage: string;
}> {
  const actorId = assertNonEmptyText(params.actorAccountId, 'actorAccountId', 128);
  const rawProject = typeof params.projectKey === 'string' ? params.projectKey.trim() : '';
  const scope = rawProject ? normalizeProjectKey(rawProject) : 'GLOBAL';
  if (scope === 'GLOBAL') {
    throw new ValidationError('Explicit non-GLOBAL Jira projectKey is required for workspace seed or reset');
  }
  if (typeof params.confirmProjectKey === 'string' && params.confirmProjectKey.trim().length > 0) {
    if (normalizeProjectKey(params.confirmProjectKey) !== scope) {
      throw new ValidationError('Cross-project reset confirmation mismatch');
    }
  }

  let normalizedIssueKey: string | null = null;
  if (params.issueKey !== undefined && typeof params.issueKey !== 'string') {
    throw new ValidationError('issueKey must be a string');
  }
  const hasExplicitIssueKey = typeof params.issueKey === 'string' && params.issueKey.trim().length > 0;
  await requireJiraProjectPermission(
    scope,
    hasExplicitIssueKey ? ['EDIT_ISSUES'] : ['EDIT_ISSUES', 'CREATE_ISSUES'],
    'seedRecallScenario',
  );
  if (hasExplicitIssueKey) {
    const verifiedIssue = await verifyJiraIssueTarget(params.issueKey!, scope);
    normalizedIssueKey = verifiedIssue.key;
  }

  await ensureSchema();
  const existing = await loadGraphDataset('default-root', scope);
  const hasExistingData =
    existing.lots.length > 0 ||
    existing.suppliers.length > 0 ||
    existing.assemblies.length > 0 ||
    existing.artifacts.length > 0;

  if (hasExistingData) {
    const confirmedScope =
      typeof params.confirmProjectKey === 'string' && params.confirmProjectKey.trim().length > 0
        ? normalizeProjectKey(params.confirmProjectKey)
        : '';
    if (params.confirmReset !== true || confirmedScope !== scope) {
      throw new ValidationError(
        `Workspace reset blocked for ${scope}: explicit confirmReset=true and matching confirmProjectKey are required to overwrite existing project records`,
      );
    }
  }

  const prefix = scope.toLowerCase();
  const rootLotId = scopeNodeId('lot-402', prefix);
  if (hasExistingData) {
    await clearWorkspaceRecords(scope);
    await recordAuditEvent(
      rootLotId,
      actorId,
      'WORKSPACE_RESET',
      `Workspace records reset for project ${scope} by ${actorId}`,
      scope,
    );
  }

  const suppliers: Supplier[] = DEMO_SUPPLIERS.map((s) => ({
    ...s,
    id: scopeNodeId(s.id, prefix),
    backupSupplierId: s.backupSupplierId ? scopeNodeId(s.backupSupplierId, prefix) : undefined,
  }));
  const lots: ComponentLot[] = DEMO_LOTS.map((l) => ({
    ...l,
    id: scopeNodeId(l.id, prefix),
    supplierId: scopeNodeId(l.supplierId, prefix),
  }));
  const assemblies: Assembly[] = DEMO_ASSEMBLIES.map((a) => ({
    ...a,
    id: scopeNodeId(a.id, prefix),
    lotIds: a.lotIds.map((lid) => scopeNodeId(lid, prefix)),
  }));
  const edges: LotEdge[] = DEMO_EDGES.map((e) => ({
    ...e,
    sourceId: scopeNodeId(e.sourceId, prefix),
    targetId: scopeNodeId(e.targetId, prefix),
  }));

  const baseArtifacts: LinkedArtifact[] = [
    {
      id: scopeNodeId('art-sop-8d', prefix),
      kind: 'CONFLUENCE_SOP',
      externalKey: 'RUN-SEC-104',
      title: 'CVE Dependency Rollback & Release Hold Runbook (PCI-DSS / SOC 2)',
      status: 'APPROVED',
    },
    {
      id: scopeNodeId('art-sop-iso', prefix),
      kind: 'CONFLUENCE_SOP',
      externalKey: 'RUN-PAY-201',
      title: 'Production Artifact Signing & Checksum Verification Policy',
      status: 'APPROVED',
    },
    {
      id: scopeNodeId('art-goal-q4', prefix),
      kind: 'ATLASSIAN_GOAL',
      externalKey: 'GOAL-REL-01',
      title: 'Zero Uncontained Vulnerable Package Deploys Q4',
      status: 'AT_RISK',
    },
    {
      id: scopeNodeId('art-goal-ev', prefix),
      kind: 'ATLASSIAN_GOAL',
      externalKey: 'GOAL-SLA-02',
      title: 'Checkout & Settlement API 99.99% Uptime SLA',
      status: 'AT_RISK',
    },
  ];

  let stage = 'upsertSuppliers';
  let counts = { suppliers: 0, lots: 0, assemblies: 0, artifacts: 0, edges: 0, audits: 0 };
  let createdIssueKey: string | null = normalizedIssueKey;
  let jiraArt: LinkedArtifact | null = null;
  let jiraEdge: LotEdge | null = null;

  try {
    for (const s of suppliers) {
      await upsertSupplier(s, scope);
      counts.suppliers += 1;
    }
    stage = 'upsertLots';
    for (const l of lots) {
      await upsertLot(l, scope);
      counts.lots += 1;
    }
    stage = 'upsertAssemblies';
    for (const a of assemblies) {
      await upsertAssembly(a, scope);
      counts.assemblies += 1;
    }

    stage = 'upsertBaseArtifacts';
    for (const art of baseArtifacts) {
      await upsertArtifact(art, scope);
      counts.artifacts += 1;
    }
    stage = 'upsertEdges';
    for (const edge of edges) {
      await upsertEdge(edge, scope);
      counts.edges += 1;
    }

    const rootLotSpec = lots[0];
    const rootSupplierName = suppliers.find((s) => s.id === rootLotSpec.supplierId)?.name;
    const rootServiceNames = assemblies.filter((a) => a.lotIds.includes(rootLotId)).map((a) => a.name);
    const demoTask = buildPackageTrackingTaskTemplate({
      lotCode: rootLotSpec.lotCode,
      partNumber: rootLotSpec.partNumber,
      partName: rootLotSpec.partName,
      firmwareVersion: rootLotSpec.firmwareVersion,
      status: rootLotSpec.status,
      unitCount: rootLotSpec.unitCount,
      sourceName: rootSupplierName,
      serviceNames: rootServiceNames,
      note: 'Demo dataset release hold for RecallTwin gate exploration.',
    });

    if (!createdIssueKey && scope) {
      stage = 'scanOrCreateJiraIssue';
      const existingIssues = await scanProjectJiraIssues(scope, lots);
      const matchingExisting = existingIssues.find((i) => i.matchedLotCode === 'REL-2610-402B');
      if (matchingExisting) {
        createdIssueKey = matchingExisting.key;
      } else {
        const created = await createCapaJiraIssue(
          scope,
          demoTask.title,
          demoTask.description,
          actorId,
        );
        if (created) {
          createdIssueKey = created.key;
        }
      }
    }

    const watchLotId = scopeNodeId('lot-409', prefix);
    if (createdIssueKey) {
      const artJiraId = scopeNodeId(`art-jira-${createdIssueKey.toLowerCase()}`, prefix);
      jiraArt = {
        id: artJiraId,
        kind: 'JIRA_ISSUE',
        externalKey: createdIssueKey,
        title: demoTask.title.slice(0, 140),
        ownerAccountId: actorId,
        status: 'IN_PROGRESS',
        url: `/browse/${createdIssueKey}`,
      };
      stage = 'upsertJiraArtifact';
      await upsertArtifact(jiraArt, scope);
      counts.artifacts += 1;

      jiraEdge = {
        sourceId: rootLotId,
        targetId: artJiraId,
        relation: 'TRACKED_IN_JIRA',
      };
      stage = 'upsertJiraEdge';
      await upsertEdge(jiraEdge, scope);
      counts.edges += 1;
    }

    stage = 'recordAuditEvents';
    await recordAuditEvent(
      watchLotId,
      actorId,
      'IQC_WATCH_ALERT',
      'Shared upstream auth dependency tree with REL-2610-402B; 280 deployments flagged for verification',
      scope,
    );
    counts.audits += 1;
    await recordAuditEvent(
      rootLotId,
      actorId,
      'QUARANTINE_HOLD_INITIATED',
      `CI/SCA check detected CVE-2026-4108 signature bypass in @acme/auth-jwt v4.2.1${createdIssueKey ? `; linked to ${createdIssueKey}` : ' (Jira issue creation unavailable)'}`,
      scope,
    );
    counts.audits += 1;
  } catch (err) {
    const reason = err instanceof Error ? err.message : 'unexpected persistence error';
    throw new Error(
      `Partial workspace seed failure for ${scope} at stage "${stage}" (persisted counts: ${JSON.stringify(counts)}): ${reason}`,
    );
  }

  const syncResult = await syncLotsToTeamworkGraph(
    lots,
    {
      suppliers,
      assemblies,
      artifacts: jiraArt ? [...baseArtifacts, jiraArt] : baseArtifacts,
      edges: jiraEdge ? [...edges, jiraEdge] : edges,
    },
    scope,
  );
  return {
    seededLots: lots.length,
    createdIssueKey,
    twgSyncMessage: syncResult.message,
  };
}
