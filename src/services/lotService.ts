import { Assembly, ComponentLot, LotStatus, RegulatedStandard, Supplier } from '../domain/types';
import {
  assertJiraIssueKey,
  assertLotStatus,
  assertNonEmptyText,
  assertPositiveNumber,
  assertSafeId,
  ValidationError,
} from '../domain/validation';
import {
  loadGraphDataset,
  recordAuditEvent,
  resolveNodeIdByQuery,
  upsertArtifact,
  upsertAssembly,
  upsertEdge,
  upsertLot,
  upsertSupplier,
} from '../storage/repository';
import { ensureSchema } from '../storage/schema';
import { fetchJiraIssueSummary, createCapaJiraIssue, postClearanceComment } from './atlassianSync';
import { syncLotsToTeamworkGraph } from './twgService';

const VALID_STANDARDS = new Set<RegulatedStandard>(['FDA_21_CFR_820', 'ISO_26262', 'AS9100']);

export interface CreateLotInput {
  actorAccountId: string;
  projectKey?: string;
  lotCode: string;
  partNumber: string;
  partName: string;
  status: LotStatus;
  unitCount: number;
  unitCostUsd: number;
  firmwareVersion?: string;
  supplierId?: string;
  newSupplierName?: string;
  newSupplierRegion?: string;
  assemblyId?: string;
  newAssemblyName?: string;
  newAssemblyStandard?: string;
  newAssemblySlaPerDay?: number;
  issueKey?: string;
  autoCreateCapa?: boolean;
  qaNote?: string;
}

function slugId(prefix: string, raw: string): string {
  const clean = raw.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 24);
  return `${prefix}-${clean || Date.now().toString(36)}`;
}

function assertStandard(value: unknown): RegulatedStandard {
  if (typeof value === 'string' && VALID_STANDARDS.has(value as RegulatedStandard)) {
    return value as RegulatedStandard;
  }
  throw new ValidationError('regulatedStandard must be FDA_21_CFR_820, ISO_26262, or AS9100');
}

async function resolveOrCreateSupplier(input: CreateLotInput): Promise<string> {
  if (input.supplierId) {
    return assertSafeId(input.supplierId, 'supplierId');
  }
  const name = assertNonEmptyText(input.newSupplierName, 'newSupplierName', 100);
  const region = assertNonEmptyText(input.newSupplierRegion ?? 'Global Supply', 'newSupplierRegion', 80);
  const id = slugId('sup', name);
  const supplier: Supplier = { id, name, tier: 'TIER_1', region, riskRating: 45 };
  await upsertSupplier(supplier);
  return id;
}

async function resolveOrCreateAssembly(input: CreateLotInput, lotId: string): Promise<string | null> {
  if (input.assemblyId) {
    return assertSafeId(input.assemblyId, 'assemblyId');
  }
  if (!input.newAssemblyName || !input.newAssemblyName.trim()) {
    return null;
  }
  const name = assertNonEmptyText(input.newAssemblyName, 'newAssemblyName', 120);
  const std = assertStandard(input.newAssemblyStandard ?? 'FDA_21_CFR_820');
  const sla = assertPositiveNumber(input.newAssemblySlaPerDay ?? 12000, 'newAssemblySlaPerDay', 500000);
  const id = slugId('asm', name);
  const assembly: Assembly = {
    id,
    name,
    productLine: 'Custom Production Line',
    regulatedStandard: std,
    slaPenaltyPerDayUsd: sla,
    lotIds: [lotId],
  };
  await upsertAssembly(assembly);
  return id;
}

export async function linkJiraIssueToLot(params: {
  actorAccountId: string;
  lotId: string;
  issueKey: string;
}): Promise<{ lotCode: string; issueKey: string; summary: string }> {
  await ensureSchema();
  const safeLotId = assertSafeId(params.lotId, 'lotId');
  const safeKey = assertJiraIssueKey(params.issueKey.trim().toUpperCase());
  const dataset = await loadGraphDataset(safeLotId);
  const lot = dataset.lots.find((l) => l.id === safeLotId);
  if (!lot) {
    throw new ValidationError(`Component lot not found: ${safeLotId}`);
  }

  const fetched = await fetchJiraIssueSummary(safeKey);
  if (!fetched) {
    throw new ValidationError(`Jira issue ${safeKey} not found or inaccessible to current user`);
  }
  const summary = fetched.summary;
  const artId = `art-jira-${safeKey.toLowerCase()}`;

  await upsertArtifact({
    id: artId,
    kind: 'JIRA_ISSUE',
    externalKey: safeKey,
    title: summary.slice(0, 140),
    ownerAccountId: params.actorAccountId,
    status: fetched.status,
    url: fetched.url,
  });
  await upsertEdge({ sourceId: safeLotId, targetId: artId, relation: 'TRACKED_IN_JIRA' });
  await postClearanceComment(
    safeKey,
    `[RecallTwin] Linked ${safeKey} to lot ${lot.lotCode} (${lot.partName}). Current lot status: ${lot.status}.`,
  );
  await recordAuditEvent(safeLotId, params.actorAccountId, 'JIRA_LINKED', `Linked ${safeKey} to ${lot.lotCode}`);

  return { lotCode: lot.lotCode, issueKey: safeKey, summary };
}

export async function createCustomLotAndLineage(input: CreateLotInput): Promise<{
  lot: ComponentLot;
  linkedIssueKey: string | null;
  twgSyncMessage: string;
}> {
  await ensureSchema();
  const lotCode = assertNonEmptyText(input.lotCode, 'lotCode', 48);
  const partNumber = assertNonEmptyText(input.partNumber, 'partNumber', 48);
  const partName = assertNonEmptyText(input.partName, 'partName', 120);
  const status = assertLotStatus(input.status);
  const unitCount = Math.round(assertPositiveNumber(input.unitCount, 'unitCount', 1000000));
  const unitCostUsd = assertPositiveNumber(input.unitCostUsd, 'unitCostUsd', 1000000);
  const lotId = slugId('lot', lotCode);

  const existing = await resolveNodeIdByQuery(lotCode);
  if (existing && existing !== lotId) {
    throw new ValidationError(`Lot code already exists under ${existing}`);
  }

  const supplierId = await resolveOrCreateSupplier(input);
  const lot: ComponentLot = {
    id: lotId,
    lotCode,
    partNumber,
    partName,
    supplierId,
    firmwareVersion: input.firmwareVersion?.trim() ? input.firmwareVersion.trim().slice(0, 48) : undefined,
    status,
    unitCount,
    unitCostUsd,
  };
  await upsertLot(lot);
  await upsertEdge({ sourceId: supplierId, targetId: lotId, relation: 'SUPPLIES' });

  const assemblyId = await resolveOrCreateAssembly(input, lotId);
  if (assemblyId) {
    await upsertEdge({ sourceId: lotId, targetId: assemblyId, relation: 'INSTALLED_IN' });
  }

  let linkedIssueKey: string | null = null;
  if (input.issueKey && input.issueKey.trim()) {
    const linked = await linkJiraIssueToLot({
      actorAccountId: input.actorAccountId,
      lotId,
      issueKey: input.issueKey,
    });
    linkedIssueKey = linked.issueKey;
  } else if (input.autoCreateCapa && input.projectKey) {
    const created = await createCapaJiraIssue(
      input.projectKey,
      `[RecallTwin CAPA] ${partName} in ${lotCode}`,
      `Registered component lot ${lotCode} (${partNumber}) with status ${status}. Units: ${unitCount}.`,
      input.actorAccountId,
    );
    if (created) {
      const artId = `art-jira-${created.key.toLowerCase()}`;
      await upsertArtifact({
        id: artId,
        kind: 'JIRA_ISSUE',
        externalKey: created.key,
        title: `[RecallTwin CAPA] ${partName} in ${lotCode}`.slice(0, 140),
        ownerAccountId: input.actorAccountId,
        status: 'TO_DO',
        url: created.url,
      });
      await upsertEdge({ sourceId: lotId, targetId: artId, relation: 'TRACKED_IN_JIRA' });
      linkedIssueKey = created.key;
    }
  }

  const noteSuffix = input.qaNote?.trim() ? ` | QA Note: ${input.qaNote.trim().slice(0, 200)}` : '';
  await recordAuditEvent(
    lotId,
    input.actorAccountId,
    'LOT_REGISTERED',
    `Registered ${lotCode} (${partName}) [${status}]${noteSuffix}`,
  );
  const sync = await syncLotsToTeamworkGraph([lot]);
  return { lot, linkedIssueKey, twgSyncMessage: sync.message };
}

function buildEightDTasks(
  lot: ComponentLot,
  supplierName: string,
  backupName: string,
): Array<{ title: string; desc: string }> {
  return [
    {
      title: `[8D-D3 Quarantine] Isolate WIP & warehouse stock for ${lot.lotCode}`,
      desc: `Quarantine all ${lot.unitCount} units of ${lot.partNumber} (${lot.partName}) pending MRB disposition.`,
    },
    {
      title: `[8D-D4 Root Cause] IQC thermal & lot trace on ${lot.partNumber} (${lot.firmwareVersion ?? 'base'})`,
      desc: `Inspect upstream batch from ${supplierName} and verify sibling lots for common-cause defect.`,
    },
    {
      title: `[8D-D5/D6 Action] Qualify ${backupName} & verify clearance`,
      desc: `Issue SCAR for ${lot.lotCode} and validate replacement assembly lot prior to lifting Jira release hold.`,
    },
  ];
}

export async function spawnEightDActionPlan(params: {
  actorAccountId: string;
  projectKey: string;
  lotId: string;
  assigneeAccountId?: string;
}): Promise<{ lotCode: string; createdKeys: string[] }> {
  await ensureSchema();
  const safeLotId = assertSafeId(params.lotId, 'lotId');
  const safeProject = assertNonEmptyText(params.projectKey, 'projectKey', 20);
  const dataset = await loadGraphDataset(safeLotId);
  const lot = dataset.lots.find((l) => l.id === safeLotId);
  if (!lot) {
    throw new ValidationError(`Component lot not found: ${safeLotId}`);
  }
  const supplier = dataset.suppliers.find((s) => s.id === lot.supplierId);
  const backup = supplier?.backupSupplierId
    ? dataset.suppliers.find((s) => s.id === supplier.backupSupplierId)
    : undefined;
  const tasks = buildEightDTasks(lot, supplier?.name ?? lot.supplierId, backup?.name ?? 'alternate supplier');

  const createdKeys: string[] = [];
  for (const task of tasks) {
    const created = await createCapaJiraIssue(safeProject, task.title, task.desc, params.assigneeAccountId);
    if (created) {
      createdKeys.push(created.key);
      const artId = `art-jira-${created.key.toLowerCase()}`;
      await upsertArtifact({
        id: artId,
        kind: 'JIRA_ISSUE',
        externalKey: created.key,
        title: task.title.slice(0, 140),
        ownerAccountId: params.assigneeAccountId ?? params.actorAccountId,
        status: 'TO_DO',
        url: created.url,
      });
      await upsertEdge({ sourceId: safeLotId, targetId: artId, relation: 'TRACKED_IN_JIRA' });
    }
  }

  await recordAuditEvent(
    safeLotId,
    params.actorAccountId,
    'CAPA_PLAN_SPAWNED',
    `Spawned ${createdKeys.length} 8D Jira tasks (${createdKeys.join(', ') || 'none'}) for ${lot.lotCode}`,
  );
  return { lotCode: lot.lotCode, createdKeys };
}

export async function recordPublishedDossierArtifact(params: {
  lotId: string;
  actorAccountId: string;
  pageId: string;
  pageTitle: string;
  pageUrl: string;
  sourceNote?: string;
}): Promise<void> {
  await ensureSchema();
  const safeLotId = assertSafeId(params.lotId, 'lotId');
  const artId = `art-conf-${assertSafeId(params.pageId, 'pageId')}`;
  await upsertArtifact({
    id: artId,
    kind: 'CONFLUENCE_SOP',
    externalKey: `8D-${params.pageId}`,
    title: params.pageTitle.slice(0, 140),
    ownerAccountId: params.actorAccountId,
    status: 'APPROVED',
    url: params.pageUrl,
  });
  await upsertEdge({ sourceId: safeLotId, targetId: artId, relation: 'GOVERNED_BY_SOP' });
  await recordAuditEvent(
    safeLotId,
    params.actorAccountId,
    'DOSSIER_PUBLISHED',
    `Published ${params.pageTitle}${params.sourceNote ? ` ${params.sourceNote}` : ''}`,
  );
}
