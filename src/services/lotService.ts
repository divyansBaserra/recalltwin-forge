import { createHash } from 'node:crypto';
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
import { fetchJiraIssueSummary, createCapaJiraIssue, postClearanceComment } from './atlassianSync';
import { syncLotsToTeamworkGraph } from './twgService';

const VALID_STANDARDS = new Set<RegulatedStandard>([
  'PCI_DSS_4_0',
  'SOC2_TYPE_II',
  'ISO_27001',
  'FDA_21_CFR_820',
  'ISO_26262',
  'AS9100',
]);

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
  const normalized = raw.trim().toLowerCase();
  const clean = normalized.replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 18);
  const hash = createHash('sha256').update(normalized).digest('hex').slice(0, 6);
  return `${prefix}-${clean || 'item'}-${hash}`;
}

function assertStandard(value: unknown): RegulatedStandard {
  if (typeof value === 'string' && VALID_STANDARDS.has(value as RegulatedStandard)) {
    return value as RegulatedStandard;
  }
  throw new ValidationError('regulatedStandard must be FDA_21_CFR_820, ISO_26262, or AS9100');
}

async function resolveOrCreateSupplier(
  input: CreateLotInput,
  knownSupplierIds: Set<string>,
): Promise<string> {
  if (input.supplierId) {
    const safeSup = assertSafeId(input.supplierId.trim(), 'supplierId');
    if (!knownSupplierIds.has(safeSup)) {
      throw new ValidationError(`Supplier not found: ${safeSup}`);
    }
    return safeSup;
  }
  const name = assertNonEmptyText(input.newSupplierName, 'newSupplierName', 100);
  const region = assertNonEmptyText(input.newSupplierRegion ?? 'Global Supply', 'newSupplierRegion', 80);
  const id = slugId('sup', name);
  if (!knownSupplierIds.has(id)) {
    const supplier: Supplier = {
      id,
      name,
      tier: 'TIER_1',
      region,
      riskRating: 45,
      maxWeeklyCapacityUnits: 500,
    };
    await upsertSupplier(supplier);
  }
  return id;
}

async function resolveOrCreateAssembly(
  input: CreateLotInput,
  lotId: string,
  knownAssemblyIds: Set<string>,
): Promise<string | null> {
  if (input.assemblyId) {
    const safeAsm = assertSafeId(input.assemblyId.trim(), 'assemblyId');
    if (!knownAssemblyIds.has(safeAsm)) {
      throw new ValidationError(`Assembly not found: ${safeAsm}`);
    }
    return safeAsm;
  }
  if (!input.newAssemblyName || !input.newAssemblyName.trim()) {
    return null;
  }
  const name = assertNonEmptyText(input.newAssemblyName, 'newAssemblyName', 120);
  const std = assertStandard(input.newAssemblyStandard ?? 'PCI_DSS_4_0');
  const sla = assertPositiveNumber(input.newAssemblySlaPerDay ?? 12000, 'newAssemblySlaPerDay', 500000);
  const id = slugId('asm', name);
  if (!knownAssemblyIds.has(id)) {
    const assembly: Assembly = {
      id,
      name,
      productLine: 'Custom Production Line',
      regulatedStandard: std,
      slaPenaltyPerDayUsd: sla,
      lotIds: [lotId],
    };
    await upsertAssembly(assembly);
  }
  return id;
}

export async function linkJiraIssueToLot(params: {
  actorAccountId: string;
  lotId: string;
  issueKey: string;
}): Promise<{ lotCode: string; issueKey: string; summary: string; commented: boolean }> {
  const safeLotId = assertSafeId(params.lotId.trim(), 'lotId');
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
  const commented = await postClearanceComment(
    safeKey,
    `[RecallTwin] Linked ${safeKey} to lot ${lot.lotCode} (${lot.partName}). Current lot status: ${lot.status}.`,
  );
  await recordAuditEvent(safeLotId, params.actorAccountId, 'JIRA_LINKED', `Linked ${safeKey} to ${lot.lotCode}`);

  return { lotCode: lot.lotCode, issueKey: safeKey, summary, commented };
}

export async function createCustomLotAndLineage(input: CreateLotInput): Promise<{
  lot: ComponentLot;
  linkedIssueKey: string | null;
  twgSyncMessage: string;
  warning?: string;
}> {
  const lotCode = assertSafeId(assertNonEmptyText(input.lotCode, 'lotCode', 48), 'lotCode');
  const partNumber = assertNonEmptyText(input.partNumber, 'partNumber', 48);
  const partName = assertNonEmptyText(input.partName, 'partName', 120);
  const status = assertLotStatus(input.status);
  const unitCount = Math.round(assertPositiveNumber(input.unitCount, 'unitCount', 1000000));
  const unitCostUsd = assertPositiveNumber(input.unitCostUsd, 'unitCostUsd', 1000000);
  const lotId = slugId('lot', lotCode);

  const existingByCode = await resolveNodeIdByQuery(lotCode);
  if (existingByCode) {
    throw new ValidationError(`Lot ${lotCode} already exists under ${existingByCode}`);
  }
  const dataset = await loadGraphDataset(lotId);
  if (dataset.lots.some((l) => l.id === lotId || l.lotCode.toLowerCase() === lotCode.toLowerCase())) {
    throw new ValidationError(`Lot ${lotCode} already exists`);
  }

  const supplierId = await resolveOrCreateSupplier(
    input,
    new Set(dataset.suppliers.map((s) => s.id)),
  );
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

  const assemblyId = await resolveOrCreateAssembly(
    input,
    lotId,
    new Set(dataset.assemblies.map((a) => a.id)),
  );
  if (assemblyId) {
    await upsertEdge({ sourceId: lotId, targetId: assemblyId, relation: 'INSTALLED_IN' });
  }

  let linkedIssueKey: string | null = null;
  let warning: string | undefined;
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
    } else {
      warning = `Lot ${lotCode} saved, but Jira CAPA issue auto-creation was rejected by ${input.projectKey}.`;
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
  return { lot, linkedIssueKey, twgSyncMessage: sync.message, warning };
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
  const safeLotId = assertSafeId(params.lotId.trim(), 'lotId');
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

  if (createdKeys.length === 0) {
    throw new ValidationError(`Unable to create 8D tasks in project ${safeProject}; check Create Issues permission.`);
  }

  await recordAuditEvent(
    safeLotId,
    params.actorAccountId,
    'CAPA_PLAN_SPAWNED',
    `Spawned ${createdKeys.length} 8D Jira tasks (${createdKeys.join(', ')}) for ${lot.lotCode}`,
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
  linkedJiraKeys?: string[];
}): Promise<void> {
  const safeLotId = assertSafeId(params.lotId.trim(), 'lotId');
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

  const jiraKeys = (params.linkedJiraKeys ?? []).slice(0, 3);
  if (jiraKeys.length > 0) {
    await Promise.allSettled(
      jiraKeys.map((issueKey) =>
        postClearanceComment(
          issueKey,
          `[RecallTwin] Published 8D CAPA Containment Report: ${params.pageTitle} (${params.pageUrl}).`,
        ),
      ),
    );
  }

  await recordAuditEvent(
    safeLotId,
    params.actorAccountId,
    'DOSSIER_PUBLISHED',
    `Published ${params.pageTitle}${params.sourceNote ? ` ${params.sourceNote}` : ''}`,
  );
}
