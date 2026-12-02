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
  { id: 'sup-apex', name: 'Keller Sensorik GmbH', tier: 'TIER_1', region: 'Stuttgart, DE', riskRating: 82, backupSupplierId: 'sup-nordic', maxWeeklyCapacityUnits: 450 },
  { id: 'sup-nordic', name: 'Bergman Electronics AB', tier: 'TIER_1', region: 'Linkoping, SE', riskRating: 18, maxWeeklyCapacityUnits: 1200 },
  { id: 'sup-kanto', name: 'Nakanishi Power Co.', tier: 'TIER_2', region: 'Kyoto, JP', riskRating: 54, backupSupplierId: 'sup-nordic', maxWeeklyCapacityUnits: 700 },
];

const DEMO_LOTS: ComponentLot[] = [
  {
    id: 'lot-402',
    lotCode: 'LOT-2026-402B',
    partNumber: 'PRS-410',
    partName: 'MEMS Differential Pressure Transducer',
    supplierId: 'sup-apex',
    firmwareVersion: 'fw-4.2.1',
    status: 'QUARANTINED',
    unitCount: 420,
    unitCostUsd: 145,
  },
  {
    id: 'lot-409',
    lotCode: 'B26-409A',
    partNumber: 'VLV-118',
    partName: 'Proportional Inspiratory Flow Valve',
    supplierId: 'sup-apex',
    firmwareVersion: 'fw-4.2.2',
    status: 'AT_RISK',
    unitCount: 280,
    unitCostUsd: 145,
  },
  {
    id: 'lot-511',
    lotCode: 'B26-511C',
    partNumber: 'PSU-24V-15',
    partName: 'Medical 24V Isolation Power Supply',
    supplierId: 'sup-kanto',
    firmwareVersion: 'rev-2.4',
    status: 'CLEARED',
    unitCount: 600,
    unitCostUsd: 85,
  },
  {
    id: 'lot-604',
    lotCode: 'B26-604D',
    partNumber: 'ADC-2480',
    partName: '24-Bit Delta-Sigma Instrumentation ADC',
    supplierId: 'sup-kanto',
    firmwareVersion: 'rev-1.9',
    status: 'AT_RISK',
    unitCount: 190,
    unitCostUsd: 210,
  },
];

const DEMO_ASSEMBLIES: Assembly[] = [
  {
    id: 'asm-cardio',
    name: 'ICU Patient Monitor PM-400',
    productLine: 'Critical Care Monitoring',
    regulatedStandard: 'FDA_21_CFR_820',
    slaPenaltyPerDayUsd: 18500,
    lotIds: ['lot-402', 'lot-511'],
  },
  {
    id: 'asm-telemetry',
    name: 'Bedside Telemetry Gateway TG-210',
    productLine: 'Clinical Networking',
    regulatedStandard: 'FDA_21_CFR_820',
    slaPenaltyPerDayUsd: 9200,
    lotIds: ['lot-409', 'lot-511'],
  },
  {
    id: 'asm-ecu',
    name: 'Critical Care Ventilator CV-800',
    productLine: 'Respiratory Systems',
    regulatedStandard: 'FDA_21_CFR_820',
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
      externalKey: 'SOP-QA-104',
      title: 'Incoming Inspection & Lot Quarantine SOP (FDA 21 CFR 820)',
      status: 'APPROVED',
    },
    {
      id: 'art-sop-iso',
      kind: 'CONFLUENCE_SOP',
      externalKey: 'QA-VENT-201',
      title: 'Respiratory Pressure Sensor Calibration & Field Release Spec',
      status: 'APPROVED',
    },
    {
      id: 'art-goal-q4',
      kind: 'ATLASSIAN_GOAL',
      externalKey: 'GOAL-ICU-01',
      title: 'Zero Uncontained Field Shipments - Critical Care Q4',
      status: 'AT_RISK',
    },
    {
      id: 'art-goal-ev',
      kind: 'ATLASSIAN_GOAL',
      externalKey: 'GOAL-VENT-02',
      title: 'Ventilator CV-800 Q4 Field Reliability Gate',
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
    const matchingExisting = existingIssues.find((i) => i.matchedLotCode === 'LOT-2026-402B');
    if (matchingExisting) {
      createdIssueKey = matchingExisting.key;
    } else {
      const created = await createCapaJiraIssue(
        params.projectKey,
        '[Recall Hold] LOT-2026-402B MEMS Pressure Transducer Offset Drift',
        'Incoming test flagged 14/125 pressure transducers (Keller Sensorik GmbH, batch 2026-W41, fw-4.2.1) exceeding +3.4% zero-offset drift at 37C. Lot LOT-2026-402B placed on quarantine hold while qualifying backup supply from Bergman Electronics AB.',
        params.actorAccountId,
      );
      if (created) {
        createdIssueKey = created.key;
      }
    }
  }

  const jiraKey = createdIssueKey ?? 'CAPA-402';
  const artJiraId = `art-jira-${jiraKey.toLowerCase()}`;
  await upsertArtifact({
    id: artJiraId,
    kind: 'JIRA_ISSUE',
    externalKey: jiraKey,
    title: 'Recall Hold: LOT-2026-402B Sensor Calibration Drift',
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
    'Shared sensor production line with lot-402; 280 units held for 48h calibration verification',
  );
  await recordAuditEvent(
    'lot-402',
    params.actorAccountId,
    'QUARANTINE_HOLD_INITIATED',
    `14/125 failed incoming calibration @ 37C (+3.4% drift); linked to ${jiraKey}`,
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
        title: 'Recall Hold: LOT-2026-402B Sensor Calibration Drift',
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
