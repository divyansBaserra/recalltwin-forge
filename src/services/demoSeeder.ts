import { Assembly, ComponentLot, LinkedArtifact, LotEdge, Supplier } from '../domain/types';
import {
  clearWorkspaceRecords,
  recordAuditEvent,
  upsertArtifact,
  upsertAssembly,
  upsertEdge,
  upsertLot,
  upsertSupplier,
} from '../storage/repository';
import { ensureSchema } from '../storage/schema';
import { createCapaJiraIssue, scanProjectJiraIssues } from './atlassianSync';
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

export async function seedRecallScenario(params: {
  actorAccountId: string;
  projectKey?: string;
  issueKey?: string;
}): Promise<{
  seededLots: number;
  createdIssueKey: string | null;
  twgSyncMessage: string;
}> {
  await ensureSchema();
  await clearWorkspaceRecords();

  for (const s of DEMO_SUPPLIERS) {
    await upsertSupplier(s);
  }
  for (const l of DEMO_LOTS) {
    await upsertLot(l);
  }
  for (const a of DEMO_ASSEMBLIES) {
    await upsertAssembly(a);
  }

  const baseArtifacts: LinkedArtifact[] = [
    {
      id: 'art-sop-8d',
      kind: 'CONFLUENCE_SOP',
      externalKey: 'RUN-SEC-104',
      title: 'CVE Dependency Rollback & Release Hold Runbook (PCI-DSS / SOC 2)',
      status: 'APPROVED',
    },
    {
      id: 'art-sop-iso',
      kind: 'CONFLUENCE_SOP',
      externalKey: 'RUN-PAY-201',
      title: 'Production Artifact Signing & Checksum Verification Policy',
      status: 'APPROVED',
    },
    {
      id: 'art-goal-q4',
      kind: 'ATLASSIAN_GOAL',
      externalKey: 'GOAL-REL-01',
      title: 'Zero Uncontained Vulnerable Package Deploys Q4',
      status: 'AT_RISK',
    },
    {
      id: 'art-goal-ev',
      kind: 'ATLASSIAN_GOAL',
      externalKey: 'GOAL-SLA-02',
      title: 'Checkout & Settlement API 99.99% Uptime SLA',
      status: 'AT_RISK',
    },
  ];

  for (const art of baseArtifacts) {
    await upsertArtifact(art);
  }
  for (const edge of DEMO_EDGES) {
    await upsertEdge(edge);
  }

  let createdIssueKey: string | null = params.issueKey ?? null;
  if (!createdIssueKey && params.projectKey) {
    const existingIssues = await scanProjectJiraIssues(params.projectKey, DEMO_LOTS);
    const matchingExisting = existingIssues.find((i) => i.matchedLotCode === 'REL-2610-402B');
    if (matchingExisting) {
      createdIssueKey = matchingExisting.key;
    } else {
      const created = await createCapaJiraIssue(
        params.projectKey,
        '[Release Hold] REL-2610-402B @acme/auth-jwt v4.2.1 Signature Validation Bypass',
        'SCA pipeline flagged signature validation bypass CVE-2026-4108 in @acme/auth-jwt (npm Upstream Registry, v4.2.1). Build REL-2610-402B placed on release hold while routing production services to Internal Artifact Mirror.',
        params.actorAccountId,
      );
      if (created) {
        createdIssueKey = created.key;
      }
    }
  }

  const jiraKey = createdIssueKey ?? 'SEC-402';
  const artJiraId = `art-jira-${jiraKey.toLowerCase()}`;
  await upsertArtifact({
    id: artJiraId,
    kind: 'JIRA_ISSUE',
    externalKey: jiraKey,
    title: 'Release Hold: @acme/auth-jwt v4.2.1 Signature Bypass',
    ownerAccountId: params.actorAccountId,
    status: 'IN_PROGRESS',
    url: createdIssueKey ? `/browse/${createdIssueKey}` : undefined,
  });
  await upsertEdge({
    sourceId: 'lot-402',
    targetId: artJiraId,
    relation: 'TRACKED_IN_JIRA',
  });

  await recordAuditEvent(
    'lot-409',
    params.actorAccountId,
    'IQC_WATCH_ALERT',
    'Shared upstream auth dependency tree with REL-2610-402B; 280 deployments flagged for verification',
  );
  await recordAuditEvent(
    'lot-402',
    params.actorAccountId,
    'QUARANTINE_HOLD_INITIATED',
    `CI/SCA check detected CVE-2026-4108 signature bypass in @acme/auth-jwt v4.2.1; linked to ${jiraKey}`,
  );

  const syncResult = await syncLotsToTeamworkGraph(DEMO_LOTS, {
    suppliers: DEMO_SUPPLIERS,
    assemblies: DEMO_ASSEMBLIES,
    artifacts: [
      ...baseArtifacts,
      {
        id: artJiraId,
        kind: 'JIRA_ISSUE',
        externalKey: jiraKey,
        title: 'Release Hold: @acme/auth-jwt v4.2.1 Signature Bypass',
        ownerAccountId: params.actorAccountId,
        status: 'IN_PROGRESS',
        url: createdIssueKey ? `/browse/${createdIssueKey}` : undefined,
      },
    ],
    edges: [
      ...DEMO_EDGES,
      { sourceId: 'lot-402', targetId: artJiraId, relation: 'TRACKED_IN_JIRA' },
    ],
  });
  return {
    seededLots: DEMO_LOTS.length,
    createdIssueKey,
    twgSyncMessage: syncResult.message,
  };
}
