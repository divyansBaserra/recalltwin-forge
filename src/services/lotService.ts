import { createHash } from 'node:crypto';
import { Assembly, ComponentLot, LotStatus, RegulatedStandard, Supplier } from '../domain/types';
import {
  assertJiraIssueKey,
  assertLotStatus,
  assertNonEmptyText,
  assertPositiveNumber,
  assertSafeId,
  normalizeProjectKey,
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
  throw new ValidationError('regulatedStandard must be PCI_DSS_4_0, SOC2_TYPE_II, or ISO_27001');
}

async function resolveOrCreateSupplier(
  input: CreateLotInput,
  knownSupplierIds: Set<string>,
  scope: string,
): Promise<string> {
  if (input.supplierId) {
    const safeSup = assertSafeId(input.supplierId.trim(), 'supplierId');
    if (!knownSupplierIds.has(safeSup)) {
      throw new ValidationError(`Registry not found: ${safeSup}`);
    }
    return safeSup;
  }
  const name = assertNonEmptyText(input.newSupplierName, 'newSupplierName', 100);
  const region = assertNonEmptyText(input.newSupplierRegion ?? 'us-east-1', 'newSupplierRegion', 80);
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
    await upsertSupplier(supplier, scope);
  }
  return id;
}

async function resolveOrCreateAssembly(
  input: CreateLotInput,
  lotId: string,
  knownAssemblyIds: Set<string>,
  scope: string,
): Promise<string | null> {
  if (input.assemblyId) {
    const safeAsm = assertSafeId(input.assemblyId.trim(), 'assemblyId');
    if (!knownAssemblyIds.has(safeAsm)) {
      throw new ValidationError(`Service not found: ${safeAsm}`);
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
      productLine: 'Core Platform Services',
      regulatedStandard: std,
      slaPenaltyPerDayUsd: sla,
      lotIds: [lotId],
    };
    await upsertAssembly(assembly, scope);
  }
  return id;
}

export async function linkJiraIssueToLot(params: {
  actorAccountId: string;
  lotId: string;
  issueKey: string;
  projectKey?: string;
}): Promise<{ lotCode: string; issueKey: string; summary: string; commented: boolean }> {
  const safeLotId = assertSafeId(params.lotId.trim(), 'lotId');
  const safeKey = assertJiraIssueKey(params.issueKey.trim().toUpperCase());
  const scope = normalizeProjectKey(params.projectKey ?? safeKey.split('-')[0]);
  const dataset = await loadGraphDataset(safeLotId, scope);
  const lot = dataset.lots.find((l) => l.id === safeLotId);
  if (!lot) {
    throw new ValidationError(`Package release not found: ${safeLotId}`);
  }

  const fetched = await fetchJiraIssueSummary(safeKey);
  if (!fetched) {
    throw new ValidationError(`Jira issue ${safeKey} not found or inaccessible to current user`);
  }
  const summary = fetched.summary;
  const artId = `art-jira-${safeKey.toLowerCase()}`;

  await upsertArtifact(
    {
      id: artId,
      kind: 'JIRA_ISSUE',
      externalKey: safeKey,
      title: summary.slice(0, 140),
      ownerAccountId: params.actorAccountId,
      status: fetched.status,
      url: fetched.url,
    },
    scope,
  );
  await upsertEdge({ sourceId: safeLotId, targetId: artId, relation: 'TRACKED_IN_JIRA' }, scope);
  const commented = await postClearanceComment(
    safeKey,
    `[RecallTwin] Linked ${safeKey} to release ${lot.lotCode} (${lot.partNumber} · ${lot.partName}). Gate state: ${lot.status}.`,
  );
  await recordAuditEvent(safeLotId, params.actorAccountId, 'JIRA_LINKED', `Linked ${safeKey} to ${lot.lotCode}`, scope);

  return { lotCode: lot.lotCode, issueKey: safeKey, summary, commented };
}

export async function createCustomLotAndLineage(input: CreateLotInput): Promise<{
  lot: ComponentLot;
  linkedIssueKey: string | null;
  twgSyncMessage: string;
  warning?: string;
}> {
  const scope = normalizeProjectKey(input.projectKey);
  const lotCode = assertSafeId(assertNonEmptyText(input.lotCode, 'lotCode', 48), 'lotCode');
  const partNumber = assertNonEmptyText(input.partNumber, 'partNumber', 48);
  const partName = assertNonEmptyText(input.partName, 'partName', 120);
  const status = assertLotStatus(input.status);
  const unitCount = Math.round(assertPositiveNumber(input.unitCount, 'unitCount', 1000000));
  const unitCostUsd = assertPositiveNumber(input.unitCostUsd, 'unitCostUsd', 1000000);
  const lotId = slugId('lot', scope === 'GLOBAL' ? lotCode : `${scope}:${lotCode}`);

  const existingByCode = await resolveNodeIdByQuery(lotCode, scope);
  if (existingByCode) {
    throw new ValidationError(`Package release ${lotCode} already exists under ${existingByCode}`);
  }
  const dataset = await loadGraphDataset(lotId, scope);
  if (dataset.lots.some((l) => l.id === lotId || l.lotCode.toLowerCase() === lotCode.toLowerCase())) {
    throw new ValidationError(`Package release ${lotCode} already exists`);
  }

  const supplierId = await resolveOrCreateSupplier(
    input,
    new Set(dataset.suppliers.map((s) => s.id)),
    scope,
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
  await upsertLot(lot, scope);
  await upsertEdge({ sourceId: supplierId, targetId: lotId, relation: 'SUPPLIES' }, scope);

  const assemblyId = await resolveOrCreateAssembly(
    input,
    lotId,
    new Set(dataset.assemblies.map((a) => a.id)),
    scope,
  );
  if (assemblyId) {
    await upsertEdge({ sourceId: lotId, targetId: assemblyId, relation: 'INSTALLED_IN' }, scope);
  }

  let linkedIssueKey: string | null = null;
  let warning: string | undefined;
  if (input.issueKey && input.issueKey.trim()) {
    const linked = await linkJiraIssueToLot({
      actorAccountId: input.actorAccountId,
      lotId,
      issueKey: input.issueKey,
      projectKey: scope,
    });
    linkedIssueKey = linked.issueKey;
  } else if (input.autoCreateCapa && input.projectKey) {
    const created = await createCapaJiraIssue(
      input.projectKey,
      `[Release Gate] ${partNumber} (${lotCode})`,
      `Registered package release ${lotCode} (${partNumber} - ${partName}) with status ${status}. Active deployments: ${unitCount}.`,
      input.actorAccountId,
    );
    if (created) {
      const artId = `art-jira-${created.key.toLowerCase()}`;
      await upsertArtifact(
        {
          id: artId,
          kind: 'JIRA_ISSUE',
          externalKey: created.key,
          title: `[Release Gate] ${partNumber} (${lotCode})`.slice(0, 140),
          ownerAccountId: input.actorAccountId,
          status: 'TO_DO',
          url: created.url,
        },
        scope,
      );
      await upsertEdge({ sourceId: lotId, targetId: artId, relation: 'TRACKED_IN_JIRA' }, scope);
      linkedIssueKey = created.key;
    } else {
      warning = `Release ${lotCode} saved, but Jira issue auto-creation was rejected by ${input.projectKey}.`;
    }
  }

  const noteSuffix = input.qaNote?.trim() ? ` | Note: ${input.qaNote.trim().slice(0, 200)}` : '';
  await recordAuditEvent(
    lotId,
    input.actorAccountId,
    'LOT_REGISTERED',
    `Registered ${lotCode} (${partNumber} · ${partName}) [${status}]${noteSuffix}`,
    scope,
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
      title: `[8D-D3 Release Hold] Block deploys for ${lot.lotCode} (${lot.partNumber})`,
      desc: `Quarantine all ${lot.unitCount} active deployments of ${lot.partNumber} (${lot.partName}) across production CI/CD gates.`,
    },
    {
      title: `[8D-D4 Root Cause] Trace CVE & SBOM checksums for ${lot.partNumber} ${lot.firmwareVersion ?? ''}`.trim(),
      desc: `Audit upstream artifact from ${supplierName} and inspect sibling services sharing transitive dependencies.`,
    },
    {
      title: `[8D-D5/D6 Rollback] Fail over to ${backupName} & verify SLA`,
      desc: `Pin verified mirror build for ${lot.lotCode} and validate green health checks before lifting the Jira release hold.`,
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
  const scope = normalizeProjectKey(safeProject);
  const dataset = await loadGraphDataset(safeLotId, scope);
  const lot = dataset.lots.find((l) => l.id === safeLotId);
  if (!lot) {
    throw new ValidationError(`Package release not found: ${safeLotId}`);
  }
  const supplier = dataset.suppliers.find((s) => s.id === lot.supplierId);
  const backup = supplier?.backupSupplierId
    ? dataset.suppliers.find((s) => s.id === supplier.backupSupplierId)
    : undefined;
  const tasks = buildEightDTasks(lot, supplier?.name ?? lot.supplierId, backup?.name ?? 'verified artifact mirror');

  const createdKeys: string[] = [];
  for (const task of tasks) {
    const created = await createCapaJiraIssue(safeProject, task.title, task.desc, params.assigneeAccountId);
    if (created) {
      createdKeys.push(created.key);
      const artId = `art-jira-${created.key.toLowerCase()}`;
      await upsertArtifact(
        {
          id: artId,
          kind: 'JIRA_ISSUE',
          externalKey: created.key,
          title: task.title.slice(0, 140),
          ownerAccountId: params.assigneeAccountId ?? params.actorAccountId,
          status: 'TO_DO',
          url: created.url,
        },
        scope,
      );
      await upsertEdge({ sourceId: safeLotId, targetId: artId, relation: 'TRACKED_IN_JIRA' }, scope);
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
    scope,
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
  projectKey?: string;
}): Promise<void> {
  const safeLotId = assertSafeId(params.lotId.trim(), 'lotId');
  const scope = normalizeProjectKey(params.projectKey);
  const artId = `art-conf-${assertSafeId(params.pageId, 'pageId')}`;
  await upsertArtifact(
    {
      id: artId,
      kind: 'CONFLUENCE_SOP',
      externalKey: `8D-${params.pageId}`,
      title: params.pageTitle.slice(0, 140),
      ownerAccountId: params.actorAccountId,
      status: 'APPROVED',
      url: params.pageUrl,
    },
    scope,
  );
  await upsertEdge({ sourceId: safeLotId, targetId: artId, relation: 'GOVERNED_BY_SOP' }, scope);

  const jiraKeys = (params.linkedJiraKeys ?? []).slice(0, 3);
  if (jiraKeys.length > 0) {
    await Promise.allSettled(
      jiraKeys.map((issueKey) =>
        postClearanceComment(
          issueKey,
          `[RecallTwin] Published 8D Incident Postmortem: ${params.pageTitle} (${params.pageUrl}).`,
        ),
      ),
    );
  }

  await recordAuditEvent(
    safeLotId,
    params.actorAccountId,
    'DOSSIER_PUBLISHED',
    `Published ${params.pageTitle}${params.sourceNote ? ` ${params.sourceNote}` : ''}`,
    scope,
  );
}
