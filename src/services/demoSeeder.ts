import { Assembly, ComponentLot, LinkedArtifact, LotEdge, Supplier } from '../domain/types';
import {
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
  { id: 'sup-apex', name: 'Apex MicroFab GmbH', tier: 'TIER_1', region: 'Munich, DE', riskRating: 82, backupSupplierId: 'sup-nordic', maxWeeklyCapacityUnits: 450 },
  { id: 'sup-nordic', name: 'Nordic Precision AB', tier: 'TIER_1', region: 'Gothenburg, SE', riskRating: 18, maxWeeklyCapacityUnits: 1200 },
  { id: 'sup-kanto', name: 'Kanto SolidCell KK', tier: 'TIER_2', region: 'Osaka, JP', riskRating: 54, backupSupplierId: 'sup-nordic', maxWeeklyCapacityUnits: 700 },
];

const DEMO_LOTS: ComponentLot[] = [
  {
    id: 'lot-402',
    lotCode: 'LOT-2026-402B',
    partNumber: 'SNS-880',
    partName: 'Optical Flow Sensor Rev-C',
    supplierId: 'sup-apex',
    firmwareVersion: 'fw-4.2.1',
    status: 'QUARANTINED',
    unitCount: 420,
    unitCostUsd: 145,
  },
  {
    id: 'lot-409',
    lotCode: 'LOT-2026-409A',
    partNumber: 'SNS-881',
    partName: 'Optical Flow Sensor Rev-D',
    supplierId: 'sup-apex',
    firmwareVersion: 'fw-4.2.2',
    status: 'AT_RISK',
    unitCount: 280,
    unitCostUsd: 145,
  },
  {
    id: 'lot-511',
    lotCode: 'LOT-2026-511C',
    partNumber: 'BAT-220',
    partName: 'Medical LiFePO4 Cell Pack',
    supplierId: 'sup-kanto',
    firmwareVersion: 'bms-2.0.4',
    status: 'CLEARED',
    unitCount: 600,
    unitCostUsd: 85,
  },
  {
    id: 'lot-604',
    lotCode: 'LOT-2026-604D',
    partNumber: 'IGBT-900',
    partName: 'SiC Traction Gate Driver',
    supplierId: 'sup-kanto',
    firmwareVersion: 'drv-1.9.0',
    status: 'AT_RISK',
    unitCount: 190,
    unitCostUsd: 210,
  },
];

const DEMO_ASSEMBLIES: Assembly[] = [
  {
    id: 'asm-cardio',
    name: 'CardioPulse ICU Monitor Gen4',
    productLine: 'MedTech Critical Care',
    regulatedStandard: 'FDA_21_CFR_820',
    slaPenaltyPerDayUsd: 18500,
    lotIds: ['lot-402', 'lot-511'],
  },
  {
    id: 'asm-telemetry',
    name: 'PulseDock Telemetry Gateway',
    productLine: 'MedTech Connected Ops',
    regulatedStandard: 'FDA_21_CFR_820',
    slaPenaltyPerDayUsd: 9200,
    lotIds: ['lot-409', 'lot-511'],
  },
  {
    id: 'asm-ecu',
    name: 'DriveCore 800V Inverter ECU',
    productLine: 'Automotive EV Powertrain',
    regulatedStandard: 'ISO_26262',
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
      externalKey: 'SOP-8D-MED',
      title: 'FDA 21 CFR 820 Immediate Lot Containment SOP',
      status: 'APPROVED',
    },
    {
      id: 'art-sop-iso',
      kind: 'CONFLUENCE_SOP',
      externalKey: 'FMEA-ISO-262',
      title: 'ISO 26262 Inverter Gate Driver FMEA Matrix',
      status: 'APPROVED',
    },
    {
      id: 'art-goal-q4',
      kind: 'ATLASSIAN_GOAL',
      externalKey: 'GOAL-ICU-01',
      title: 'Zero Uncontained Field Recalls - MedTech ICU Q4',
      status: 'AT_RISK',
    },
    {
      id: 'art-goal-ev',
      kind: 'ATLASSIAN_GOAL',
      externalKey: 'GOAL-EV-03',
      title: 'EV Powertrain SOP Readiness Gate',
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
        '[CAPA-8D] LOT-2026-402B Optical Flow Zero-Offset Drift in ICU Monitors',
        'IQC & burn-in test flagged 14/125 optical flow sensors (Apex MicroFab GmbH, batch 2026-W41, fw-4.2.1) exceeding +3.4% drift at 37C (AQL 0.65% breach). Lot LOT-2026-402B placed under QUARANTINED hold pending MRB disposition and Nordic Precision AB qualification.',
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
    title: 'CAPA-8D: LOT-2026-402B Sensor Drift Containment',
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
    'Same wafer foundry line as lot-402; 280 units held for 48h thermal drift verification',
  );
  await recordAuditEvent(
    'lot-402',
    params.actorAccountId,
    'QUARANTINE_HOLD_INITIATED',
    `14/125 failed burn-in @ 37C (+3.4% offset); containment CAPA linked to ${jiraKey}`,
  );

  const syncResult = await syncLotsToTeamworkGraph(DEMO_LOTS);
  return {
    seededLots: DEMO_LOTS.length,
    createdIssueKey,
    twgSyncMessage: syncResult.message,
  };
}
