import { createHash } from 'node:crypto';
import {
  Assembly,
  ComponentLot,
  LotIdentityResolution,
  LotStatus,
  NormalizedPackageIdentityInput,
  PackageIdentityRecord,
  RegulatedStandard,
  Supplier,
} from '../domain/types';
import { buildLegacyPackageIdentity, normalizePurlPackageIdentity } from '../domain/packageIdentity';
import {
  buildPackageTrackingTaskTemplate,
  buildRemediationTaskTemplates,
  formatJiraGateStatus,
  formatJiraPackageLabel,
} from '../domain/jiraIssueTemplates';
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
  buildScopedJiraArtifactId,
  findPackageIdentityByArtifactKey,
  findProjectJiraArtifactIdByIssueKey,
  listRecentAuditEvents,
  loadGraphDataset,
  recordAuditEvent,
  resolveNodeIdByQuery,
  upsertArtifact,
  upsertAssembly,
  upsertEdge,
  upsertLot,
  upsertLotWithIdentity,
  upsertSupplier,
} from '../storage/repository';
import { createCapaJiraIssue, postClearanceComment } from './atlassianSync';
import {
  requireJiraProjectPermission,
  VerifiedJiraIssueTarget,
  verifyJiraIssueTarget,
  verifyJiraProjectCreateTarget,
} from './jiraAuth';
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
  purl?: string;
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

async function resolveProjectJiraArtifactId(
  projectKey: string,
  issueKey: string,
): Promise<string> {
  const safeKey = assertJiraIssueKey(assertSafeId(issueKey, 'issueKey'));
  const existingId = await findProjectJiraArtifactIdByIssueKey(safeKey, projectKey);
  return existingId ?? buildScopedJiraArtifactId(projectKey, safeKey);
}

function assertStandard(value: unknown): RegulatedStandard {
  if (typeof value === 'string' && VALID_STANDARDS.has(value as RegulatedStandard)) {
    return value as RegulatedStandard;
  }
  throw new ValidationError('regulatedStandard must be PCI_DSS_4_0, SOC2_TYPE_II, or ISO_27001');
}

function wrapPartialWriteError(
  operation: string,
  stage: string,
  scope: string,
  committed: string[],
  err: unknown,
): Error {
  const reason = err instanceof Error ? err.message : 'unexpected persistence error';
  console.warn('[RecallTwin] Multi-step write failed cleanly with partial state', {
    operation,
    stage,
    scope,
    committed,
    reason,
  });
  return new Error(
    `Partial write failure in ${operation} at stage "${stage}" (project=${scope}; already committed: ${committed.join(', ') || 'none'}): ${reason}`,
  );
}

interface SupplierPlan {
  id: string;
  newSupplier?: Supplier;
}

interface AssemblyPlan {
  id: string | null;
  newAssembly?: Assembly;
}

function optionalStringField(value: unknown, fieldName: string): string | undefined {
  if (value === undefined) {
    return undefined;
  }
  if (typeof value !== 'string') {
    throw new ValidationError(`${fieldName} must be a string`);
  }
  return value;
}

function planSupplier(
  input: CreateLotInput,
  existingSuppliers: Supplier[],
  scope: string,
): SupplierPlan {
  const supplierIdInput = optionalStringField(input.supplierId, 'supplierId');
  if (supplierIdInput && supplierIdInput.trim().length > 0) {
    const safeSup = assertSafeId(supplierIdInput.trim(), 'supplierId');
    if (!existingSuppliers.some((s) => s.id === safeSup)) {
      throw new ValidationError(`Registry not found: ${safeSup}`);
    }
    return { id: safeSup };
  }
  const name = assertNonEmptyText(input.newSupplierName, 'newSupplierName', 100);
  const existingByName = existingSuppliers.find((s) => s.name.toLowerCase() === name.toLowerCase());
  if (existingByName) {
    return { id: existingByName.id };
  }
  const region = assertNonEmptyText(input.newSupplierRegion ?? 'us-east-1', 'newSupplierRegion', 80);
  const id = slugId('sup', scope === 'GLOBAL' ? name : `${scope}:${name}`);
  return {
    id,
    newSupplier: {
      id,
      name,
      tier: 'TIER_1',
      region,
      riskRating: 45,
      maxWeeklyCapacityUnits: 500,
    },
  };
}

function planAssembly(
  input: CreateLotInput,
  lotId: string,
  existingAssemblies: Assembly[],
  scope: string,
): AssemblyPlan {
  const assemblyIdInput = optionalStringField(input.assemblyId, 'assemblyId');
  if (assemblyIdInput && assemblyIdInput.trim().length > 0) {
    const safeAsm = assertSafeId(assemblyIdInput.trim(), 'assemblyId');
    if (!existingAssemblies.some((a) => a.id === safeAsm)) {
      throw new ValidationError(`Service not found: ${safeAsm}`);
    }
    return { id: safeAsm };
  }
  const newAssemblyInput = optionalStringField(input.newAssemblyName, 'newAssemblyName');
  if (!newAssemblyInput || !newAssemblyInput.trim()) {
    return { id: null };
  }
  const name = assertNonEmptyText(newAssemblyInput, 'newAssemblyName', 120);
  const existingByName = existingAssemblies.find((a) => a.name.toLowerCase() === name.toLowerCase());
  if (existingByName) {
    return { id: existingByName.id };
  }
  const std = assertStandard(input.newAssemblyStandard ?? 'PCI_DSS_4_0');
  const sla = assertPositiveNumber(input.newAssemblySlaPerDay ?? 12000, 'newAssemblySlaPerDay', 500000);
  const id = slugId('asm', scope === 'GLOBAL' ? name : `${scope}:${name}`);
  return {
    id,
    newAssembly: {
      id,
      name,
      productLine: 'Core Platform Services',
      regulatedStandard: std,
      slaPenaltyPerDayUsd: sla,
      lotIds: [lotId],
    },
  };
}

export async function linkJiraIssueToLot(params: {
  actorAccountId: string;
  lotId: string;
  issueKey: string;
  projectKey?: string;
}): Promise<{ lotCode: string; issueKey: string; summary: string; commented: boolean }> {
  const actorId = assertNonEmptyText(params.actorAccountId, 'actorAccountId', 128);
  const rawLotId = optionalStringField(params.lotId, 'lotId') ?? '';
  const rawIssueKey = optionalStringField(params.issueKey, 'issueKey') ?? '';
  const safeLotId = assertSafeId(rawLotId.trim(), 'lotId');
  const safeKey = assertJiraIssueKey(rawIssueKey.trim().toUpperCase());
  const rawProject = optionalStringField(params.projectKey, 'projectKey')?.trim() ?? '';
  const scope = rawProject ? normalizeProjectKey(rawProject) : 'GLOBAL';
  if (scope === 'GLOBAL') {
    throw new ValidationError('Authoritative projectKey is required to link a Jira issue');
  }

  await requireJiraProjectPermission(scope, ['EDIT_ISSUES'], 'linkJiraIssueToLot');
  const dataset = await loadGraphDataset(safeLotId, scope);
  const lot = dataset.lots.find((l) => l.id === safeLotId);
  if (!lot) {
    throw new ValidationError(`Package release not found: ${safeLotId}`);
  }

  const fetched = await verifyJiraIssueTarget(safeKey, scope);
  await requireJiraProjectPermission(scope, ['EDIT_ISSUES'], 'linkJiraIssueToLot', safeKey);
  const summary = fetched.summary;
  const artId = await resolveProjectJiraArtifactId(scope, fetched.key);
  const committed: string[] = [];
  let commented = false;
  let currentStage = 'upsertArtifact';

  try {
    await upsertArtifact(
      {
        id: artId,
        kind: 'JIRA_ISSUE',
        externalKey: fetched.key,
        title: summary.slice(0, 140),
        ownerAccountId: actorId,
        status: fetched.status,
        url: fetched.url,
      },
      scope,
    );
    committed.push(`artifact:${artId}`);

    currentStage = 'upsertTrackEdge';
    await upsertEdge({ sourceId: safeLotId, targetId: artId, relation: 'TRACKED_IN_JIRA' }, scope);
    committed.push(`edge:${safeLotId}->${artId}`);

    currentStage = 'postClearanceComment';
    commented = await postClearanceComment(
      fetched.key,
      `[RecallTwin] Linked ${fetched.key} to ${formatJiraPackageLabel(lot)}. Release gate: ${formatJiraGateStatus(lot.status)}.`,
    );

    currentStage = 'recordAuditEvent';
    await recordAuditEvent(
      safeLotId,
      actorId,
      'JIRA_LINKED',
      `Linked ${fetched.key} to ${lot.lotCode}${commented ? '' : ' (Jira comment skipped)'}`,
      scope,
    );
    committed.push('auditEvent');
  } catch (err) {
    throw wrapPartialWriteError('linkJiraIssueToLot', currentStage, scope, committed, err);
  }

  return { lotCode: lot.lotCode, issueKey: fetched.key, summary, commented };
}

export async function createCustomLotAndLineage(input: CreateLotInput): Promise<{
  lot: ComponentLot;
  identity?: PackageIdentityRecord;
  identityResolution?: LotIdentityResolution;
  linkedIssueKey: string | null;
  twgSyncMessage: string;
  warning?: string;
}> {
  const actorId = assertNonEmptyText(input.actorAccountId, 'actorAccountId', 128);
  const scope = normalizeProjectKey(input.projectKey);
  const lotCode = assertSafeId(assertNonEmptyText(input.lotCode, 'lotCode', 48), 'lotCode');
  const partNumber = assertNonEmptyText(input.partNumber, 'partNumber', 48);
  const partName = assertNonEmptyText(input.partName, 'partName', 120);
  const purlInput = optionalStringField(input.purl, 'purl')?.trim() ?? '';
  const status = assertLotStatus(input.status);
  const unitCount = Math.round(assertPositiveNumber(input.unitCount, 'unitCount', 1000000));
  const unitCostUsd = assertPositiveNumber(input.unitCostUsd, 'unitCostUsd', 1000000);

  let normalizedPurlIdentity: NormalizedPackageIdentityInput | null = null;
  let existingPurlIdentity: PackageIdentityRecord | null = null;
  if (purlInput.length > 0) {
    if (scope === 'GLOBAL') {
      throw new ValidationError('Authoritative non-GLOBAL projectKey is required when specifying a package PURL');
    }
    normalizedPurlIdentity = normalizePurlPackageIdentity(purlInput);
    existingPurlIdentity = await findPackageIdentityByArtifactKey(
      normalizedPurlIdentity.artifactKeySha256,
      normalizedPurlIdentity.canonicalArtifactIdentity,
      scope,
    );
  }

  const existingByCode = await resolveNodeIdByQuery(lotCode, scope);
  let lotId = existingPurlIdentity
    ? existingPurlIdentity.lotId
    : slugId('lot', scope === 'GLOBAL' ? lotCode : `${scope}:${lotCode}`);
  const dataset = await loadGraphDataset(lotId, scope);
  const existingLot = dataset.lots.find((l) => l.id === lotId);

  if (existingPurlIdentity) {
    if (existingByCode && existingByCode !== existingPurlIdentity.lotId) {
      throw new ValidationError(
        `Package release ${lotCode} belongs to ${existingByCode}, whereas this package PURL is already anchored to ${existingPurlIdentity.lotId}`,
      );
    }
  } else {
    const lotByCodeOrId = dataset.lots.find(
      (l) => l.id === lotId || l.lotCode.toLowerCase() === lotCode.toLowerCase(),
    );
    if (existingByCode || lotByCodeOrId) {
      // Allow idempotent completion ONLY when this exact lot row exists without a LOT_REGISTERED audit event
      // (indicating an earlier mid-flight write interruption rather than a completed registration).
      const recentAudits = await listRecentAuditEvents(50, scope);
      const alreadyRegistered =
        !lotByCodeOrId ||
        lotByCodeOrId.id !== lotId ||
        recentAudits.some((e) => e.lot_id === lotId && e.action_type === 'LOT_REGISTERED');
      if (alreadyRegistered) {
        throw new ValidationError(
          existingByCode
            ? `Package release ${lotCode} already exists under ${existingByCode}`
            : `Package release ${lotCode} already exists`,
        );
      }
    }
  }

  // Validate all SQL entities & external Jira targets BEFORE the first SQL write.
  const supplierPlan = planSupplier(input, dataset.suppliers, scope);
  const assemblyPlan = planAssembly(input, lotId, dataset.assemblies, scope);

  const issueKeyInput = optionalStringField(input.issueKey, 'issueKey');
  const firmwareInput = optionalStringField(input.firmwareVersion, 'firmwareVersion');
  const qaNoteInput = optionalStringField(input.qaNote, 'qaNote');
  const requestedIssueKey =
    issueKeyInput && issueKeyInput.trim().length > 0
      ? assertJiraIssueKey(issueKeyInput.trim().toUpperCase())
      : null;

  let verifiedIssueTarget: VerifiedJiraIssueTarget | null = null;
  let preResolvedJiraArtifactId: string | null = null;
  if (requestedIssueKey) {
    if (scope === 'GLOBAL') {
      throw new ValidationError('Authoritative projectKey is required when linking a Jira issue');
    }
    await requireJiraProjectPermission(scope, ['EDIT_ISSUES'], 'createCustomLotAndLineage');
    verifiedIssueTarget = await verifyJiraIssueTarget(requestedIssueKey, scope);
    await requireJiraProjectPermission(scope, ['EDIT_ISSUES'], 'createCustomLotAndLineage', requestedIssueKey);
    preResolvedJiraArtifactId = await resolveProjectJiraArtifactId(scope, verifiedIssueTarget.key);
  } else if (input.autoCreateCapa) {
    if (scope === 'GLOBAL') {
      throw new ValidationError('Authoritative projectKey is required when autoCreateCapa is enabled');
    }
    await requireJiraProjectPermission(scope, ['EDIT_ISSUES', 'CREATE_ISSUES'], 'createCustomLotAndLineage');
    await verifyJiraProjectCreateTarget(scope);
  }

  const effectiveLotCode = existingLot ? existingLot.lotCode : lotCode;
  const effectiveStatus: LotStatus =
    existingLot?.status === 'QUARANTINED' && status !== 'QUARANTINED' ? 'QUARANTINED' : status;
  let lot: ComponentLot = {
    id: lotId,
    lotCode: effectiveLotCode,
    partNumber,
    partName,
    supplierId: existingLot?.supplierId ?? supplierPlan.id,
    firmwareVersion: firmwareInput?.trim()
      ? firmwareInput.trim().slice(0, 48)
      : normalizedPurlIdentity?.versionString
        ? normalizedPurlIdentity.versionString.slice(0, 48)
        : existingLot?.firmwareVersion,
    status: effectiveStatus,
    unitCount,
    unitCostUsd,
  };
  let savedIdentity: PackageIdentityRecord | undefined;
  let identityResolution: LotIdentityResolution | undefined;
  const committed: string[] = [];
  let currentStage = supplierPlan.newSupplier ? 'upsertSupplier' : 'upsertLot';
  let linkedIssueKey: string | null = null;
  let warning: string | undefined;

  try {
    if (supplierPlan.newSupplier) {
      await upsertSupplier(supplierPlan.newSupplier, scope);
      committed.push(`supplier:${supplierPlan.id}`);
    }

    currentStage = 'upsertLot';
    if (scope !== 'GLOBAL') {
      const identityInput = normalizedPurlIdentity ?? buildLegacyPackageIdentity(lot);
      const idRes = await upsertLotWithIdentity(lot, identityInput, scope);
      lot = idRes.lot;
      lotId = lot.id;
      savedIdentity = idRes.identity;
      identityResolution = idRes.resolution;
    } else {
      await upsertLot(lot, scope);
    }
    committed.push(`lot:${lotId}`);

    currentStage = 'upsertSuppliesEdge';
    await upsertEdge({ sourceId: supplierPlan.id, targetId: lotId, relation: 'SUPPLIES' }, scope);
    committed.push(`edge:${supplierPlan.id}->${lotId}`);

    if (assemblyPlan.newAssembly) {
      currentStage = 'upsertAssembly';
      await upsertAssembly(assemblyPlan.newAssembly, scope);
      committed.push(`assembly:${assemblyPlan.newAssembly.id}`);
    }
    if (assemblyPlan.id) {
      currentStage = 'upsertInstalledInEdge';
      await upsertEdge({ sourceId: lotId, targetId: assemblyPlan.id, relation: 'INSTALLED_IN' }, scope);
      committed.push(`edge:${lotId}->${assemblyPlan.id}`);
    }

    if (verifiedIssueTarget) {
      const artId =
        preResolvedJiraArtifactId ?? (await resolveProjectJiraArtifactId(scope, verifiedIssueTarget.key));
      currentStage = 'upsertJiraArtifact';
      await upsertArtifact(
        {
          id: artId,
          kind: 'JIRA_ISSUE',
          externalKey: verifiedIssueTarget.key,
          title: verifiedIssueTarget.summary.slice(0, 140),
          ownerAccountId: actorId,
          status: verifiedIssueTarget.status,
          url: verifiedIssueTarget.url,
        },
        scope,
      );
      committed.push(`artifact:${artId}`);

      currentStage = 'upsertJiraEdge';
      await upsertEdge({ sourceId: lotId, targetId: artId, relation: 'TRACKED_IN_JIRA' }, scope);
      committed.push(`edge:${lotId}->${artId}`);

      const commented = await postClearanceComment(
        verifiedIssueTarget.key,
        `[RecallTwin] Linked ${verifiedIssueTarget.key} to ${formatJiraPackageLabel(lot)}. Release gate: ${formatJiraGateStatus(lot.status)}.`,
      );
      linkedIssueKey = verifiedIssueTarget.key;
      if (!commented) {
        warning = `Linked ${verifiedIssueTarget.key}, but posting status comment to Jira failed.`;
      }
    } else if (input.autoCreateCapa && scope !== 'GLOBAL') {
      currentStage = 'createCapaJiraIssue';
      const sourceName =
        supplierPlan.newSupplier?.name ??
        dataset.suppliers.find((s) => s.id === supplierPlan.id)?.name;
      const serviceName =
        assemblyPlan.newAssembly?.name ??
        (assemblyPlan.id
          ? dataset.assemblies.find((a) => a.id === assemblyPlan.id)?.name
          : undefined);
      const trackingTask = buildPackageTrackingTaskTemplate({
        lotCode: lot.lotCode,
        partNumber: lot.partNumber,
        partName: lot.partName,
        firmwareVersion: lot.firmwareVersion,
        packageName: savedIdentity?.packageName,
        namespace: savedIdentity?.namespace,
        versionString: savedIdentity?.versionString,
        status: lot.status,
        unitCount: lot.unitCount,
        sourceName,
        serviceNames: serviceName ? [serviceName] : [],
        purl: savedIdentity?.canonicalPurl,
        note: qaNoteInput?.trim(),
      });
      const created = await createCapaJiraIssue(
        scope,
        trackingTask.title,
        trackingTask.description,
        actorId,
      );
      if (created) {
        committed.push(`jiraIssue:${created.key}`);
        const artId = await resolveProjectJiraArtifactId(scope, created.key.trim().toUpperCase());
        currentStage = 'upsertCreatedJiraArtifact';
        await upsertArtifact(
          {
            id: artId,
            kind: 'JIRA_ISSUE',
            externalKey: created.key,
            title: trackingTask.title.slice(0, 140),
            ownerAccountId: actorId,
            status: 'TO_DO',
            url: created.url,
          },
          scope,
        );
        committed.push(`artifact:${artId}`);

        currentStage = 'upsertCreatedJiraEdge';
        await upsertEdge({ sourceId: lotId, targetId: artId, relation: 'TRACKED_IN_JIRA' }, scope);
        committed.push(`edge:${lotId}->${artId}`);
        linkedIssueKey = created.key;
      } else {
        warning = `Release ${lotCode} saved in SQL, but Jira issue auto-creation failed for ${scope} (partial state: retry issue link separately).`;
      }
    }

    currentStage = 'recordAuditEvent';
    const noteSuffix = qaNoteInput?.trim() ? ` | Note: ${qaNoteInput.trim().slice(0, 200)}` : '';
    await recordAuditEvent(
      lotId,
      actorId,
      'LOT_REGISTERED',
      `Registered ${lotCode} (${partNumber} · ${partName}) [${status}]${noteSuffix}`,
      scope,
    );
    committed.push('auditEvent');
  } catch (err) {
    throw wrapPartialWriteError('createCustomLotAndLineage', currentStage, scope, committed, err);
  }

  const sync = await syncLotsToTeamworkGraph([lot], undefined, scope !== 'GLOBAL' ? scope : undefined);
  return {
    lot,
    ...(savedIdentity ? { identity: savedIdentity } : {}),
    ...(identityResolution ? { identityResolution } : {}),
    linkedIssueKey,
    twgSyncMessage: sync.message,
    warning,
  };
}

export async function spawnEightDActionPlan(params: {
  actorAccountId: string;
  projectKey: string;
  lotId?: string;
  assigneeAccountId?: string;
  mode?: 'SINGLE_TASK' | 'THREE_STEP_PLAN';
}): Promise<{ lotCode: string; createdKeys: string[]; warning?: string }> {
  const actorId = assertNonEmptyText(params.actorAccountId, 'actorAccountId', 128);
  const safeProject = assertNonEmptyText(params.projectKey, 'projectKey', 20);
  const scope = normalizeProjectKey(safeProject);
  if (scope === 'GLOBAL') {
    throw new ValidationError('Authoritative Jira projectKey is required to create remediation tasks');
  }
  const rawAssignee = optionalStringField(params.assigneeAccountId, 'assigneeAccountId');
  const safeAssigneeAccountId =
    rawAssignee !== undefined && rawAssignee.trim().length > 0
      ? assertNonEmptyText(rawAssignee, 'assigneeAccountId', 128)
      : undefined;
  const dataset = await loadGraphDataset('default-root', scope);
  const rawRequestedLot = optionalStringField(params.lotId, 'lotId');
  const requested = rawRequestedLot ? rawRequestedLot.trim() : '';
  const lot = requested
    ? dataset.lots.find((l) => l.id === assertSafeId(requested, 'lotId') || l.lotCode.toLowerCase() === requested.toLowerCase())
    : dataset.lots[0];
  if (!lot) {
    throw new ValidationError(`Package release not found: ${requested || '(empty workspace)'}`);
  }
  await verifyJiraProjectCreateTarget(scope);

  const safeLotId = lot.id;
  const supplier = dataset.suppliers.find((s) => s.id === lot.supplierId);
  const backup = supplier?.backupSupplierId
    ? dataset.suppliers.find((s) => s.id === supplier.backupSupplierId)
    : undefined;
  const affectedAssemblies = dataset.assemblies.filter((a) => a.lotIds.includes(lot.id));
  const affectedAsmIds = new Set(affectedAssemblies.map((a) => a.id));
  const relatedPackageCount = dataset.lots.filter(
    (other) =>
      other.id !== lot.id &&
      (other.supplierId === lot.supplierId ||
        dataset.assemblies.some((a) => affectedAsmIds.has(a.id) && a.lotIds.includes(other.id))),
  ).length;
  const tasks =
    params.mode === 'SINGLE_TASK'
      ? [
          buildPackageTrackingTaskTemplate({
            lotCode: lot.lotCode,
            partNumber: lot.partNumber,
            partName: lot.partName,
            firmwareVersion: lot.firmwareVersion,
            status: lot.status,
            unitCount: lot.unitCount,
            sourceName: supplier?.name,
            serviceNames: affectedAssemblies.map((a) => a.name),
          }),
        ]
      : buildRemediationTaskTemplates({
          lot,
          supplierName: supplier?.name,
          backupSupplierName: backup?.name,
          affectedServices: affectedAssemblies.map((a) => a.name),
          relatedPackageCount,
        });

  const createdKeys: string[] = [];
  const committed: string[] = [];
  let currentStage = 'createCapaJiraIssue';
  try {
    for (const task of tasks) {
      currentStage = 'createCapaJiraIssue';
      const created = await createCapaJiraIssue(scope, task.title, task.description, safeAssigneeAccountId);
      if (created) {
        createdKeys.push(created.key);
        committed.push(`jiraIssue:${created.key}`);
        const artId = await resolveProjectJiraArtifactId(scope, created.key.trim().toUpperCase());
        currentStage = 'upsertArtifact';
        await upsertArtifact(
          {
            id: artId,
            kind: 'JIRA_ISSUE',
            externalKey: created.key,
            title: task.title.slice(0, 140),
            ownerAccountId: safeAssigneeAccountId ?? actorId,
            status: 'TO_DO',
            url: created.url,
          },
          scope,
        );
        committed.push(`artifact:${artId}`);

        currentStage = 'upsertTrackEdge';
        await upsertEdge({ sourceId: safeLotId, targetId: artId, relation: 'TRACKED_IN_JIRA' }, scope);
        committed.push(`edge:${safeLotId}->${artId}`);
      }
    }

    if (createdKeys.length === 0) {
      throw new ValidationError(`Unable to create remediation tasks in project ${scope}; check Create Issues permission.`);
    }

    currentStage = 'recordAuditEvent';
    const createdSummary =
      params.mode === 'SINGLE_TASK'
        ? `Created Jira task (${createdKeys.join(', ')}) for ${lot.lotCode}`
        : `Created ${createdKeys.length} remediation Jira task(s) (${createdKeys.join(', ')}) for ${lot.lotCode}`;
    await recordAuditEvent(
      safeLotId,
      actorId,
      'CAPA_PLAN_SPAWNED',
      createdSummary,
      scope,
    );
    committed.push('auditEvent');
  } catch (err) {
    if (committed.length === 0 && err instanceof ValidationError) {
      throw err;
    }
    throw wrapPartialWriteError('spawnEightDActionPlan', currentStage, scope, committed, err);
  }

  const warning =
    createdKeys.length < tasks.length
      ? `Created ${createdKeys.length} of ${tasks.length} Jira remediation tasks in ${scope}; remaining task creations failed.`
      : undefined;
  return { lotCode: lot.lotCode, createdKeys, ...(warning ? { warning } : {}) };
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
  const safeLotId = assertSafeId((optionalStringField(params.lotId, 'lotId') ?? '').trim(), 'lotId');
  const scope = normalizeProjectKey(params.projectKey);
  const artId = `art-conf-${assertSafeId(params.pageId, 'pageId')}`;
  const committed: string[] = [];
  let currentStage = 'upsertArtifact';
  try {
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
    committed.push(`artifact:${artId}`);

    currentStage = 'upsertSopEdge';
    await upsertEdge({ sourceId: safeLotId, targetId: artId, relation: 'GOVERNED_BY_SOP' }, scope);
    committed.push(`edge:${safeLotId}->${artId}`);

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

    currentStage = 'recordAuditEvent';
    await recordAuditEvent(
      safeLotId,
      params.actorAccountId,
      'DOSSIER_PUBLISHED',
      `Published ${params.pageTitle}${params.sourceNote ? ` ${params.sourceNote}` : ''}`,
      scope,
    );
    committed.push('auditEvent');
  } catch (err) {
    throw wrapPartialWriteError('recordPublishedDossierArtifact', currentStage, scope, committed, err);
  }
}
