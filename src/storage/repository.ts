import { createHash, randomUUID } from 'node:crypto';
import { sql, UpdateQueryResponse } from '@forge/sql';
import {
  AdvisoryRating,
  AdvisoryRecord,
  AdvisoryReference,
  ApplicabilityStatus,
  Assembly,
  BlastRadiusInput,
  ComponentLot,
  CycloneDxAnalysisState,
  EdgeEvidenceRecord,
  FindingEvidenceSource,
  FindingObservationRecord,
  FixProvenance,
  GraphRelation,
  LinkedArtifact,
  LotEdge,
  LotIdentityResolution,
  LotStatus,
  LotWithIdentityResult,
  MatchConfidence,
  NormalizedPackageIdentityInput,
  PackageFindingRecord,
  PackageIdentityKind,
  PackageIdentityRecord,
  RegistryTrustLevel,
  SbomComponentMembershipRecord,
  SbomDocumentRecord,
  SbomLifecycleState,
  Supplier,
  VulnerabilitySeverity,
} from '../domain/types';
import {
  buildLegacyPackageIdentity,
  buildScopedPackageLotId,
  isApprovedPublicRegistryOrigin,
  PKG_IDENTITY_BOUNDS,
} from '../domain/packageIdentity';
import {
  assertJiraIssueKey,
  assertLotStatus,
  assertNonEmptyText,
  assertSafeId,
  clampPositiveInt,
  normalizeProjectKey,
  ValidationError,
} from '../domain/validation';
import { ensureSbomSchemaReady, ensureSchema, ensureVulnerabilitySchemaReady } from './schema';

interface SupplierRow {
  id: string;
  name: string;
  tier: 'TIER_1' | 'TIER_2';
  region: string;
  risk_rating: number;
  backup_supplier_id: string | null;
  max_weekly_capacity_units: number | null;
}

interface LotRow {
  id: string;
  lot_code: string;
  part_number: string;
  part_name: string;
  supplier_id: string;
  firmware_version: string | null;
  status: LotStatus;
  unit_count: number;
  unit_cost_usd: number;
}

interface AssemblyRow {
  id: string;
  name: string;
  product_line: string;
  regulated_standard: 'FDA_21_CFR_820' | 'ISO_26262' | 'AS9100';
  sla_penalty_per_day_usd: number;
}

interface EdgeRow {
  source_id: string;
  target_id: string;
  relation: LotEdge['relation'];
}

interface ArtifactRow {
  id: string;
  kind: LinkedArtifact['kind'];
  external_key: string;
  title: string;
  owner_account_id: string | null;
  owner_name: string | null;
  status: string | null;
  url: string | null;
}

export interface AuditEventRow {
  id: string;
  lot_id: string;
  actor_account_id: string;
  action_type: string;
  detail: string;
  created_at: string;
}

export function isMissingTableError(err: unknown): boolean {
  if (!err || typeof err !== 'object') {
    return false;
  }
  const e = err as {
    message?: string;
    context?: { debug?: { code?: string; errno?: number; message?: string } };
  };
  const debug = e.context?.debug;
  if (debug?.code === 'ER_NO_SUCH_TABLE' || debug?.errno === 1146 || debug?.errno === 1054) {
    return true;
  }
  const combined = `${e.message ?? ''} ${debug?.message ?? ''}`;
  return (
    combined.includes("doesn't exist") ||
    combined.includes('ER_NO_SUCH_TABLE') ||
    combined.includes('Unknown column')
  );
}

export function isDuplicateKeyError(err: unknown): boolean {
  if (!err || typeof err !== 'object') {
    return false;
  }
  const e = err as {
    code?: unknown;
    errno?: unknown;
    message?: unknown;
    context?: { debug?: { code?: unknown; errno?: unknown; message?: unknown } };
  };
  const debug = e.context?.debug;
  if (debug?.code === 'ER_DUP_ENTRY' || debug?.errno === 1062 || e.code === 'ER_DUP_ENTRY' || e.errno === 1062) {
    return true;
  }
  const combined = `${typeof e.message === 'string' ? e.message : ''} ${typeof debug?.message === 'string' ? debug.message : ''}`;
  return combined.includes('ER_DUP_ENTRY') || combined.includes('Duplicate entry');
}

async function withSchemaRetry<T>(fn: () => Promise<T>): Promise<T> {
  try {
    return await fn();
  } catch (err) {
    if (isMissingTableError(err)) {
      await ensureSchema();
      return fn();
    }
    throw err;
  }
}

export async function loadGraphDataset(rootId: string, projectKey?: string): Promise<BlastRadiusInput> {
  const safeRoot = assertSafeId(rootId, 'rootId');
  const scope = normalizeProjectKey(projectKey);

  const [supRes, lotRes, asmRes, edgeRes, artRes] = await withSchemaRetry(() =>
    Promise.all([
      sql
        .prepare<SupplierRow>(
          `SELECT id, name, tier, region, risk_rating, backup_supplier_id, max_weekly_capacity_units FROM rt_suppliers WHERE project_key = ? ORDER BY id ASC LIMIT 500`,
        )
        .bindParams(scope)
        .execute(),
      sql
        .prepare<LotRow>(
          `SELECT id, lot_code, part_number, part_name, supplier_id, firmware_version, status, unit_count, unit_cost_usd FROM rt_component_lots WHERE project_key = ? ORDER BY id ASC LIMIT 500`,
        )
        .bindParams(scope)
        .execute(),
      sql
        .prepare<AssemblyRow>(
          `SELECT id, name, product_line, regulated_standard, sla_penalty_per_day_usd FROM rt_assemblies WHERE project_key = ? ORDER BY id ASC LIMIT 500`,
        )
        .bindParams(scope)
        .execute(),
      sql
        .prepare<EdgeRow>(
          `SELECT source_id, target_id, relation FROM rt_lot_edges WHERE project_key = ? ORDER BY edge_key ASC LIMIT 1500`,
        )
        .bindParams(scope)
        .execute(),
      sql
        .prepare<ArtifactRow>(
          `SELECT id, kind, external_key, title, owner_account_id, owner_name, status, url FROM rt_linked_artifacts WHERE project_key = ? ORDER BY id ASC LIMIT 500`,
        )
        .bindParams(scope)
        .execute(),
    ]),
  );

  const edges: LotEdge[] = edgeRes.rows.map((r) => ({
    sourceId: r.source_id,
    targetId: r.target_id,
    relation: r.relation,
  }));

  const suppliers: Supplier[] = supRes.rows.map((r) => ({
    id: r.id,
    name: r.name,
    tier: r.tier,
    region: r.region,
    riskRating: r.risk_rating,
    backupSupplierId: r.backup_supplier_id ?? undefined,
    maxWeeklyCapacityUnits: r.max_weekly_capacity_units ?? undefined,
  }));

  const lots: ComponentLot[] = lotRes.rows.map((r) => ({
    id: r.id,
    lotCode: r.lot_code,
    partNumber: r.part_number,
    partName: r.part_name,
    supplierId: r.supplier_id,
    firmwareVersion: r.firmware_version ?? undefined,
    status: r.status,
    unitCount: r.unit_count,
    unitCostUsd: Number(r.unit_cost_usd),
  }));

  const assemblies: Assembly[] = asmRes.rows.map((r) => ({
    id: r.id,
    name: r.name,
    productLine: r.product_line,
    regulatedStandard: r.regulated_standard,
    slaPenaltyPerDayUsd: r.sla_penalty_per_day_usd,
    lotIds: edges.filter((e) => e.targetId === r.id && e.relation === 'INSTALLED_IN').map((e) => e.sourceId),
  }));

  const artifacts: LinkedArtifact[] = artRes.rows.map((r) => ({
    id: r.id,
    kind: r.kind,
    externalKey: r.external_key,
    title: r.title,
    ownerAccountId: r.owner_account_id ?? undefined,
    ownerName: r.owner_name ?? undefined,
    status: r.status ?? undefined,
    url: r.url ?? undefined,
  }));

  return { rootId: safeRoot, suppliers, lots, assemblies, artifacts, edges };
}

export interface LotMatchCandidate {
  id: string;
  lotCode: string;
  partNumber: string;
}

const STRICT_JIRA_PROJECT_PATTERN = /^[A-Z][A-Z0-9_]{0,19}$/;

function assertStrictJiraProjectKey(projectKey: unknown, contextLabel: string): string {
  if (typeof projectKey !== 'string') {
    throw new ValidationError(`Valid non-GLOBAL Jira projectKey is required for ${contextLabel}`);
  }
  const normalized = projectKey.trim().toUpperCase();
  if (normalized.length === 0 || normalized === 'GLOBAL' || !STRICT_JIRA_PROJECT_PATTERN.test(normalized)) {
    throw new ValidationError(`Valid non-GLOBAL Jira projectKey is required for ${contextLabel}`);
  }
  return normalized;
}

export function buildScopedJiraArtifactId(projectKey: string, issueKey: string): string {
  const scopeUpper = assertStrictJiraProjectKey(projectKey, 'scoped Jira artifact ID');
  const safeIdKey = assertSafeId(issueKey, 'issueKey');
  const safeIssueKey = assertJiraIssueKey(safeIdKey);
  const scope = scopeUpper.toLowerCase();
  const keyLower = safeIssueKey.toLowerCase();
  const candidate = `art-jira-${scope}-${keyLower}`;
  if (candidate.length <= 64) {
    return candidate;
  }
  const hash = createHash('sha256').update(`${scope}:${keyLower}`).digest('hex').slice(0, 14);
  return `art-jira-${scope.slice(0, 12)}-${keyLower.slice(0, 27)}-${hash}`;
}

export async function listProjectLotMatchCandidates(projectKey?: string): Promise<LotMatchCandidate[]> {
  const scope = normalizeProjectKey(projectKey);
  const res = await withSchemaRetry(() =>
    sql
      .prepare<{ id: string; lot_code: string; part_number: string }>(
        `SELECT id, lot_code, part_number FROM rt_component_lots WHERE project_key = ? ORDER BY id ASC LIMIT 500`,
      )
      .bindParams(scope)
      .execute(),
  );
  return res.rows.map((r) => ({
    id: r.id,
    lotCode: r.lot_code,
    partNumber: r.part_number,
  }));
}

export async function findProjectJiraArtifactIdByIssueKey(
  issueKey: string,
  projectKey?: string,
): Promise<string | null> {
  const safeKey = assertJiraIssueKey(assertSafeId(issueKey, 'issueKey'));
  const scope = assertStrictJiraProjectKey(projectKey, 'Jira artifact lookup');
  const res = await withSchemaRetry(() =>
    sql
      .prepare<{ match_count: number; single_id: string | null }>(
        `SELECT COUNT(*) AS match_count, MIN(id) AS single_id FROM rt_linked_artifacts WHERE kind = 'JIRA_ISSUE' AND LOWER(external_key) = LOWER(?) AND UPPER(TRIM(project_key)) = ?`,
      )
      .bindParams(safeKey, scope)
      .execute(),
  );
  const matchCount = Number(res.rows[0]?.match_count ?? 0);
  if (matchCount > 1) {
    throw new ValidationError(
      `Ambiguous duplicate Jira artifact links found for ${safeKey} in project ${scope}. Clean up duplicate artifact records before updating.`,
    );
  }
  if (matchCount === 1) {
    const singleId = res.rows[0]?.single_id;
    if (!singleId) {
      throw new ValidationError(`Corrupt Jira artifact match for ${safeKey} in project ${scope}`);
    }
    return singleId;
  }
  return null;
}

export async function resolveNodeIdByQuery(queryText: string, projectKey?: string): Promise<string | null> {
  const safe = assertNonEmptyText(queryText, 'targetId', 64);
  const scope = normalizeProjectKey(projectKey);

  const lotById = await withSchemaRetry(() =>
    sql
      .prepare<{ id: string }>(
        `SELECT id FROM rt_component_lots WHERE project_key = ? AND (id = ? OR LOWER(lot_code) = LOWER(?)) LIMIT 1`,
      )
      .bindParams(scope, safe, safe)
      .execute(),
  );
  if (lotById.rows[0]?.id) {
    return lotById.rows[0].id;
  }

  const artByKey = await withSchemaRetry(() =>
    sql
      .prepare<{ id: string }>(
        `SELECT id FROM rt_linked_artifacts WHERE project_key = ? AND (id = ? OR LOWER(external_key) = LOWER(?)) LIMIT 1`,
      )
      .bindParams(scope, safe, safe)
      .execute(),
  );
  return artByKey.rows[0]?.id ?? null;
}

export type LinkedArtifactScopeLookup =
  | { status: 'NOT_FOUND' }
  | { status: 'UNIQUE'; artifactId: string; projectKey: string }
  | { status: 'AMBIGUOUS'; projectKeys: string[] }
  | { status: 'CROSS_PROJECT_UNVERIFIED'; projectKeys: string[] };

export async function findLinkedArtifactScopeByIssueKey(
  issueKey: string,
  currentProjectKey?: string,
): Promise<LinkedArtifactScopeLookup> {
  const safeKey = assertNonEmptyText(issueKey, 'issueKey', 64);
  const normalizedCurrent =
    typeof currentProjectKey === 'string' && currentProjectKey.trim().length > 0
      ? normalizeProjectKey(currentProjectKey)
      : 'GLOBAL';
  const currentScope = normalizedCurrent !== 'GLOBAL' ? normalizedCurrent : null;

  if (currentScope) {
    const localRes = await withSchemaRetry(() =>
      sql
        .prepare<{ match_count: number; single_id: string | null }>(
          `SELECT COUNT(*) AS match_count, MIN(id) AS single_id FROM rt_linked_artifacts WHERE kind = 'JIRA_ISSUE' AND LOWER(external_key) = LOWER(?) AND UPPER(TRIM(project_key)) = ?`,
        )
        .bindParams(safeKey, currentScope)
        .execute(),
    );
    const localCount = Number(localRes.rows[0]?.match_count ?? 0);
    if (localCount > 1) {
      return {
        status: 'AMBIGUOUS',
        projectKeys: [currentScope],
      };
    }
    if (localCount === 1 && localRes.rows[0]?.single_id) {
      return {
        status: 'UNIQUE',
        artifactId: localRes.rows[0].single_id,
        projectKey: currentScope,
      };
    }
  }

  const res = await withSchemaRetry(() =>
    sql
      .prepare<{ project_key: string; match_count: number; single_id: string | null }>(
        `SELECT UPPER(TRIM(project_key)) AS project_key, COUNT(*) AS match_count, MIN(id) AS single_id FROM rt_linked_artifacts WHERE kind = 'JIRA_ISSUE' AND LOWER(external_key) = LOWER(?) GROUP BY UPPER(TRIM(project_key)) ORDER BY UPPER(TRIM(project_key)) ASC LIMIT 50`,
      )
      .bindParams(safeKey)
      .execute(),
  );
  if (res.rows.length === 0) {
    return { status: 'NOT_FOUND' };
  }
  const projectKeys = Array.from(new Set(res.rows.map((row) => normalizeProjectKey(row.project_key))));
  const hasIntraProjectDuplicates = res.rows.some((row) => Number(row.match_count ?? 0) > 1);
  if (res.rows.length > 1 || projectKeys.length > 1 || hasIntraProjectDuplicates) {
    return {
      status: 'AMBIGUOUS',
      projectKeys,
    };
  }
  return {
    status: 'CROSS_PROJECT_UNVERIFIED',
    projectKeys,
  };
}

export function didConditionalUpdateMatchRow(rows: unknown): boolean {
  if (!rows || typeof rows !== 'object' || Array.isArray(rows)) {
    return false;
  }
  const res = rows as Partial<UpdateQueryResponse>;
  const hasAffectedField = res.affectedRows !== undefined;
  const affectedRows =
    typeof res.affectedRows === 'number' && Number.isInteger(res.affectedRows) && res.affectedRows >= 0
      ? res.affectedRows
      : null;
  if (hasAffectedField && affectedRows === null) {
    return false;
  }

  if (res.info !== undefined && typeof res.info !== 'string') {
    return false;
  }
  let matched: number | null = null;
  let changed: number | null = null;
  if (typeof res.info === 'string' && res.info.trim().length > 0) {
    const matchedMatch = /Rows matched:\s*(\d+)/i.exec(res.info);
    const changedMatch = /Changed:\s*(\d+)/i.exec(res.info);
    matched = matchedMatch ? Number(matchedMatch[1]) : null;
    changed = changedMatch ? Number(changedMatch[1]) : null;
  }

  // Reject contradictory driver metadata (e.g., affectedRows > 0 with Rows matched: 0,
  // affectedRows > matched, Changed > matched, or Changed > affectedRows).
  if (matched !== null && affectedRows !== null && affectedRows > matched) {
    return false;
  }
  if (changed !== null && matched !== null && changed > matched) {
    return false;
  }
  if (changed !== null && affectedRows !== null && changed > affectedRows) {
    return false;
  }

  if (matched !== null) {
    return matched > 0;
  }
  if (affectedRows !== null && affectedRows > 0) {
    return true;
  }
  return false;
}

export async function updateLotStatus(
  lotId: string,
  status: LotStatus,
  actorAccountId: string,
  reason: string,
  projectKey?: string,
): Promise<ComponentLot | null> {
  const safeId = assertSafeId(lotId, 'lotId');
  const safeStatus = assertLotStatus(status);
  const safeActor = assertNonEmptyText(actorAccountId, 'actorAccountId', 128);
  const safeReason = assertNonEmptyText(reason, 'reason', 400);
  const scope = normalizeProjectKey(projectKey);

  const existingRes = await withSchemaRetry(() =>
    sql
      .prepare<LotRow & { project_key?: string }>(
        `SELECT id, lot_code, part_number, part_name, supplier_id, firmware_version, status, unit_count, unit_cost_usd, project_key FROM rt_component_lots WHERE id = ? AND project_key = ? LIMIT 1`,
      )
      .bindParams(safeId, scope)
      .execute(),
  );
  const existingRow = existingRes.rows[0];
  if (!existingRow) {
    return null;
  }

  const updateRes = await withSchemaRetry(() =>
    sql
      .prepare<UpdateQueryResponse>(`UPDATE rt_component_lots SET status = ? WHERE id = ? AND project_key = ?`)
      .bindParams(safeStatus, safeId, scope)
      .execute(),
  );
  if (!didConditionalUpdateMatchRow(updateRes?.rows)) {
    return null;
  }

  await recordAuditEvent(safeId, safeActor, `STATUS_${safeStatus}`, safeReason, scope);

  return {
    id: existingRow.id,
    lotCode: existingRow.lot_code,
    partNumber: existingRow.part_number,
    partName: existingRow.part_name,
    supplierId: existingRow.supplier_id,
    firmwareVersion: existingRow.firmware_version ?? undefined,
    status: safeStatus,
    unitCount: existingRow.unit_count,
    unitCostUsd: Number(existingRow.unit_cost_usd),
  };
}

export async function recordAuditEvent(
  lotId: string,
  actorAccountId: string,
  actionType: string,
  detail: string,
  projectKey?: string,
): Promise<void> {
  const id = `evt-${randomUUID().replace(/-/g, '').slice(0, 16)}`;
  const now = new Date().toISOString();
  const scope = normalizeProjectKey(projectKey);
  await withSchemaRetry(() =>
    sql
      .prepare(
        `INSERT INTO rt_audit_events (id, lot_id, actor_account_id, action_type, detail, created_at, project_key) VALUES (?, ?, ?, ?, ?, ?, ?)`,
      )
      .bindParams(
        id,
        assertSafeId(lotId, 'lotId'),
        assertNonEmptyText(actorAccountId, 'actorAccountId', 128),
        assertNonEmptyText(actionType, 'actionType', 48),
        assertNonEmptyText(detail, 'detail', 512),
        now,
        scope,
      )
      .execute(),
  );
}

export async function listRecentAuditEvents(
  limitCount: number = 25,
  projectKey?: string,
): Promise<AuditEventRow[]> {
  const page = await listAuditEventsPage(limitCount, 0, projectKey);
  return page.events;
}

export async function listAuditEventsPage(
  limitCount: number = 25,
  offsetCount: number = 0,
  projectKey?: string,
): Promise<{ events: AuditEventRow[]; totalCount: number; hasMore: boolean }> {
  const boundedLimit = Math.max(1, Math.min(limitCount, 50));
  const boundedOffset = Math.max(0, Math.min(offsetCount, 5000));
  const scope = normalizeProjectKey(projectKey);
  const [rowsRes, countRes] = await withSchemaRetry(() =>
    Promise.all([
      sql
        .prepare<AuditEventRow>(
          `SELECT id, lot_id, actor_account_id, action_type, detail, created_at FROM rt_audit_events WHERE project_key = ? ORDER BY created_at DESC LIMIT ${boundedLimit} OFFSET ${boundedOffset}`,
        )
        .bindParams(scope)
        .execute(),
      sql
        .prepare<{ cnt: number }>(
          `SELECT COUNT(*) AS cnt FROM rt_audit_events WHERE project_key = ?`,
        )
        .bindParams(scope)
        .execute(),
    ]),
  );
  const totalCount = Number(countRes.rows[0]?.cnt ?? rowsRes.rows.length);
  return {
    events: rowsRes.rows.slice(0, boundedLimit),
    totalCount,
    hasMore: boundedOffset + rowsRes.rows.length < totalCount,
  };
}

/**
 * Bounded query for the newest workflow-gate and invalidation events in a project so
 * workflow verification never disappears when >25 non-gate audit entries accumulate.
 */
export async function listLatestWorkflowAndInvalidationAuditEvents(
  projectKey: string,
): Promise<AuditEventRow[]> {
  const scope = normalizeProjectKey(projectKey);
  const res = await withSchemaRetry(() =>
    sql
      .prepare<AuditEventRow>(
        `SELECT id, lot_id, actor_account_id, action_type, detail, created_at FROM rt_audit_events WHERE project_key = ? AND action_type IN ('WORKFLOW_GATE_PASSED', 'WORKFLOW_GATE_BLOCKED', 'VULNERABILITY_POLICY_UPDATED', 'WORKSPACE_RESET') ORDER BY created_at DESC LIMIT 25`,
      )
      .bindParams(scope)
      .execute(),
  );
  return res.rows.slice(0, 25);
}

type ScopedUpsertTable =
  | 'rt_suppliers'
  | 'rt_component_lots'
  | 'rt_assemblies'
  | 'rt_linked_artifacts'
  | 'rt_lot_edges';

async function executeScopedUpsert(params: {
  table: ScopedUpsertTable;
  pkColumn: 'id' | 'edge_key';
  pkValue: string;
  scope: string;
  insertSql: string;
  insertParams: unknown[];
  updateSql: string;
  updateParams: unknown[];
}): Promise<void> {
  try {
    await withSchemaRetry(() =>
      sql.prepare(params.insertSql).bindParams(...params.insertParams).execute(),
    );
    return;
  } catch (err) {
    if (!isDuplicateKeyError(err)) {
      throw err;
    }
  }

  const ownerRes = await withSchemaRetry(() =>
    sql
      .prepare<{ project_key: string }>(
        `SELECT project_key FROM ${params.table} WHERE ${params.pkColumn} = ? LIMIT 1`,
      )
      .bindParams(params.pkValue)
      .execute(),
  );
  const ownerRow = ownerRes.rows[0];
  if (!ownerRow) {
    throw new ValidationError(
      `Ownership verification failed for ${params.table} (${params.pkValue}); retry operation`,
    );
  }
  if (normalizeProjectKey(ownerRow.project_key) !== params.scope) {
    throw new ValidationError(
      `Cross-project ID conflict on ${params.table} (${params.pkValue}): record belongs to another project`,
    );
  }

  const updateRes = await withSchemaRetry(() =>
    sql.prepare<UpdateQueryResponse>(params.updateSql).bindParams(...params.updateParams).execute(),
  );
  if (!didConditionalUpdateMatchRow(updateRes?.rows)) {
    throw new ValidationError(
      `Scoped upsert failed for ${params.table} (${params.pkValue}): record no longer exists or belongs to another project`,
    );
  }
}

export async function upsertSupplier(s: Supplier, projectKey?: string): Promise<void> {
  const scope = normalizeProjectKey(projectKey);
  await executeScopedUpsert({
    table: 'rt_suppliers',
    pkColumn: 'id',
    pkValue: s.id,
    scope,
    insertSql: `INSERT INTO rt_suppliers (id, name, tier, region, risk_rating, backup_supplier_id, max_weekly_capacity_units, project_key)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    insertParams: [
      s.id,
      s.name,
      s.tier,
      s.region,
      s.riskRating,
      s.backupSupplierId ?? null,
      s.maxWeeklyCapacityUnits ?? null,
      scope,
    ],
    updateSql: `UPDATE rt_suppliers
                SET name = ?, tier = ?, region = ?, risk_rating = ?, backup_supplier_id = ?, max_weekly_capacity_units = ?
                WHERE id = ? AND project_key = ?`,
    updateParams: [
      s.name,
      s.tier,
      s.region,
      s.riskRating,
      s.backupSupplierId ?? null,
      s.maxWeeklyCapacityUnits ?? null,
      s.id,
      scope,
    ],
  });
}

export async function upsertLot(l: ComponentLot, projectKey?: string): Promise<void> {
  const scope = normalizeProjectKey(projectKey);
  await executeScopedUpsert({
    table: 'rt_component_lots',
    pkColumn: 'id',
    pkValue: l.id,
    scope,
    insertSql: `INSERT INTO rt_component_lots (id, lot_code, part_number, part_name, supplier_id, firmware_version, status, unit_count, unit_cost_usd, project_key)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    insertParams: [
      l.id,
      l.lotCode,
      l.partNumber,
      l.partName,
      l.supplierId,
      l.firmwareVersion ?? null,
      l.status,
      l.unitCount,
      l.unitCostUsd,
      scope,
    ],
    updateSql: `UPDATE rt_component_lots
                SET lot_code = ?, part_number = ?, part_name = ?, supplier_id = ?, firmware_version = ?, status = ?, unit_count = ?, unit_cost_usd = ?
                WHERE id = ? AND project_key = ?`,
    updateParams: [
      l.lotCode,
      l.partNumber,
      l.partName,
      l.supplierId,
      l.firmwareVersion ?? null,
      l.status,
      l.unitCount,
      l.unitCostUsd,
      l.id,
      scope,
    ],
  });
}

export async function upsertAssembly(a: Assembly, projectKey?: string): Promise<void> {
  const scope = normalizeProjectKey(projectKey);
  await executeScopedUpsert({
    table: 'rt_assemblies',
    pkColumn: 'id',
    pkValue: a.id,
    scope,
    insertSql: `INSERT INTO rt_assemblies (id, name, product_line, regulated_standard, sla_penalty_per_day_usd, project_key)
                VALUES (?, ?, ?, ?, ?, ?)`,
    insertParams: [a.id, a.name, a.productLine, a.regulatedStandard, a.slaPenaltyPerDayUsd, scope],
    updateSql: `UPDATE rt_assemblies
                SET name = ?, product_line = ?, regulated_standard = ?, sla_penalty_per_day_usd = ?
                WHERE id = ? AND project_key = ?`,
    updateParams: [a.name, a.productLine, a.regulatedStandard, a.slaPenaltyPerDayUsd, a.id, scope],
  });
}

export async function upsertArtifact(a: LinkedArtifact, projectKey?: string): Promise<void> {
  const scope = normalizeProjectKey(projectKey);
  await executeScopedUpsert({
    table: 'rt_linked_artifacts',
    pkColumn: 'id',
    pkValue: a.id,
    scope,
    insertSql: `INSERT INTO rt_linked_artifacts (id, kind, external_key, title, owner_account_id, owner_name, status, url, project_key)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    insertParams: [
      a.id,
      a.kind,
      a.externalKey,
      a.title,
      a.ownerAccountId ?? null,
      a.ownerName ?? null,
      a.status ?? null,
      a.url ?? null,
      scope,
    ],
    updateSql: `UPDATE rt_linked_artifacts
                SET kind = ?, external_key = ?, title = ?, owner_account_id = ?, owner_name = ?, status = ?, url = ?
                WHERE id = ? AND project_key = ?`,
    updateParams: [
      a.kind,
      a.externalKey,
      a.title,
      a.ownerAccountId ?? null,
      a.ownerName ?? null,
      a.status ?? null,
      a.url ?? null,
      a.id,
      scope,
    ],
  });
}

export async function upsertEdge(e: LotEdge, projectKey?: string, explicitEdgeKey?: string): Promise<void> {
  const scope = normalizeProjectKey(projectKey);
  const rawKey = explicitEdgeKey?.trim() || `${scope}:${e.sourceId}:${e.relation}:${e.targetId}`;
  const edgeKey =
    rawKey.length <= 160
      ? rawKey
      : `${rawKey.slice(0, 140)}-${createHash('sha256').update(rawKey).digest('hex').slice(0, 16)}`;
  await executeScopedUpsert({
    table: 'rt_lot_edges',
    pkColumn: 'edge_key',
    pkValue: edgeKey,
    scope,
    insertSql: `INSERT INTO rt_lot_edges (edge_key, source_id, target_id, relation, project_key)
                VALUES (?, ?, ?, ?, ?)`,
    insertParams: [edgeKey, e.sourceId, e.targetId, e.relation, scope],
    updateSql: `UPDATE rt_lot_edges
                SET source_id = ?, target_id = ?, relation = ?
                WHERE edge_key = ? AND project_key = ?`,
    updateParams: [e.sourceId, e.targetId, e.relation, edgeKey, scope],
  });
}

export async function clearWorkspaceRecords(projectKey: string): Promise<void> {
  if (typeof projectKey !== 'string' || projectKey.trim().length === 0) {
    throw new ValidationError('Explicit Jira projectKey is required for clearWorkspaceRecords');
  }
  const trimmed = projectKey.trim();
  if (!/^[A-Za-z0-9_-]{1,20}$/.test(trimmed)) {
    throw new ValidationError(`Invalid projectKey for clearWorkspaceRecords: ${trimmed}`);
  }
  const scope = normalizeProjectKey(trimmed);
  if (scope === 'GLOBAL') {
    throw new ValidationError('clearWorkspaceRecords cannot target GLOBAL scope');
  }
  // Preserve immutable rt_audit_events history across workspace resets; clear only mutable graph/entity tables.
  const tables = [
    'rt_finding_observations',
    'rt_package_findings',
    'rt_advisories',
    'rt_linked_artifacts',
    'rt_edge_evidence',
    'rt_sbom_components',
    'rt_sbom_documents',
    'rt_lot_edges',
    'rt_assemblies',
    'rt_package_identities',
    'rt_component_lots',
    'rt_suppliers',
  ] as const;

  for (const table of tables) {
    await withSchemaRetry(() =>
      sql
        .prepare(`DELETE FROM ${table} WHERE project_key = ?`)
        .bindParams(scope)
        .execute(),
    );
  }
}

interface PackageIdentityRow {
  lot_id: string;
  project_key: string;
  identity_kind: PackageIdentityKind;
  artifact_key_sha256: string;
  canonical_artifact_identity: string;
  canonical_purl: string | null;
  raw_purl: string | null;
  ecosystem: string;
  namespace: string | null;
  package_name: string;
  version_string: string | null;
  registry_origin: string;
  registry_trust: RegistryTrustLevel;
  digest_alg: string | null;
  digest_hex: string | null;
  qualifiers_json: string | null;
  registry_alias: string | null;
}

const VALID_REGISTRY_TRUSTS = new Set<RegistryTrustLevel>([
  'UNKNOWN',
  'CLAIMED_PRIVATE',
  'CLAIMED_PUBLIC',
  'VERIFIED_PUBLIC',
]);

const TRUST_RANK: Readonly<Record<RegistryTrustLevel, number>> = {
  UNKNOWN: 0,
  CLAIMED_PRIVATE: 1,
  CLAIMED_PUBLIC: 2,
  VERIFIED_PUBLIC: 3,
};

export class PartialLotIdentityWriteError extends Error {
  readonly lotId: string;
  readonly projectKey: string;
  readonly lotCommitted = true;
  readonly identityCommitted = false;
  readonly causeError: unknown;

  constructor(lotId: string, projectKey: string, causeError: unknown) {
    const reason = causeError instanceof Error ? causeError.message : 'identity persistence failure';
    super(`Partial write for ${projectKey}/${lotId}: lot persisted, package identity failed (${reason})`);
    this.name = 'PartialLotIdentityWriteError';
    this.lotId = lotId;
    this.projectKey = projectKey;
    this.causeError = causeError;
  }
}

export class ConcurrentArtifactWinnerError extends ValidationError {
  readonly winningIdentity: PackageIdentityRecord;

  constructor(winningIdentity: PackageIdentityRecord) {
    super(`Package identity already bound to winning lot ${winningIdentity.lotId} in ${winningIdentity.projectKey}`);
    this.name = 'ConcurrentArtifactWinnerError';
    this.winningIdentity = winningIdentity;
  }
}

export function assertExplicitProjectScope(projectKey: unknown): string {
  if (typeof projectKey !== 'string' || projectKey.trim().length === 0) {
    throw new ValidationError('Explicit non-GLOBAL projectKey is required for package identity operations');
  }
  const trimmed = projectKey.trim().toUpperCase();
  if (!/^[A-Z][A-Z0-9_]{0,19}$/.test(trimmed) || trimmed === 'GLOBAL') {
    throw new ValidationError('Invalid or GLOBAL projectKey rejected for package identity operations');
  }
  return trimmed;
}

function hasExactProjectScope(storedProjectKey: unknown, expectedScope: string): boolean {
  return typeof storedProjectKey === 'string' && storedProjectKey.trim().toUpperCase() === expectedScope;
}

function mapPackageIdentityRow(row: PackageIdentityRow): PackageIdentityRecord {
  return {
    lotId: row.lot_id,
    projectKey: row.project_key,
    identityKind: row.identity_kind,
    artifactKeySha256: row.artifact_key_sha256,
    canonicalArtifactIdentity: row.canonical_artifact_identity,
    canonicalPurl: row.canonical_purl,
    rawPurl: row.raw_purl,
    ecosystem: row.ecosystem,
    namespace: row.namespace,
    packageName: row.package_name,
    versionString: row.version_string,
    registryOrigin: row.registry_origin,
    registryTrust: row.registry_trust,
    digestAlg: row.digest_alg,
    digestHex: row.digest_hex,
    qualifiersJson: row.qualifiers_json,
    registryAlias: row.registry_alias,
  };
}

function validateNullableMaxLen(value: string | null, fieldName: string, maxLen: number): void {
  if (value !== null && value.length > maxLen) {
    throw new ValidationError(`${fieldName} exceeds max schema length ${maxLen}`);
  }
}

function isValidImmutableDigest(alg: string | null, hex: string | null): boolean {
  if (!alg || !hex) {
    return false;
  }
  const a = alg.toLowerCase();
  const expected = a === 'sha256' ? 64 : a === 'sha384' ? 96 : a === 'sha512' ? 128 : 0;
  return expected > 0 && hex.length === expected && /^[a-f0-9]+$/i.test(hex);
}

function validatePackageIdentityInput(identity: NormalizedPackageIdentityInput): void {
  if (!/^[a-f0-9]{64}$/.test(identity.artifactKeySha256)) {
    throw new ValidationError('artifactKeySha256 must be a 64-char lowercase hex digest');
  }
  assertNonEmptyText(identity.canonicalArtifactIdentity, 'canonicalArtifactIdentity', PKG_IDENTITY_BOUNDS.canonicalArtifactIdentity);
  assertNonEmptyText(identity.packageName, 'packageName', PKG_IDENTITY_BOUNDS.packageName);
  assertNonEmptyText(identity.ecosystem, 'ecosystem', PKG_IDENTITY_BOUNDS.ecosystem);
  assertNonEmptyText(identity.registryOrigin, 'registryOrigin', PKG_IDENTITY_BOUNDS.registryOrigin);
  validateNullableMaxLen(identity.namespace, 'namespace', PKG_IDENTITY_BOUNDS.namespace);
  validateNullableMaxLen(identity.versionString, 'versionString', PKG_IDENTITY_BOUNDS.versionString);
  validateNullableMaxLen(identity.digestAlg, 'digestAlg', PKG_IDENTITY_BOUNDS.digestAlg);
  validateNullableMaxLen(identity.digestHex, 'digestHex', PKG_IDENTITY_BOUNDS.digestHex);
  validateNullableMaxLen(identity.registryAlias, 'registryAlias', PKG_IDENTITY_BOUNDS.registryAlias);
  validateNullableMaxLen(identity.canonicalPurl, 'canonicalPurl', PKG_IDENTITY_BOUNDS.canonicalPurl);
  validateNullableMaxLen(identity.rawPurl, 'rawPurl', PKG_IDENTITY_BOUNDS.rawPurl);
  validateNullableMaxLen(identity.qualifiersJson, 'qualifiersJson', PKG_IDENTITY_BOUNDS.qualifiersJson);

  if (!VALID_REGISTRY_TRUSTS.has(identity.registryTrust)) {
    throw new ValidationError(`Unsupported registryTrust: ${String(identity.registryTrust)}`);
  }
  if (identity.identityKind === 'PURL') {
    if (!identity.rawPurl || !identity.canonicalPurl) {
      throw new ValidationError('PURL package identity requires rawPurl and canonicalPurl');
    }
    if (identity.ecosystem === 'oci') {
      if (identity.digestAlg !== 'sha256' || !isValidImmutableDigest('sha256', identity.digestHex)) {
        throw new ValidationError('OCI package identity requires a valid 64-hex sha256 digest');
      }
    } else if (
      (!identity.versionString || identity.versionString.trim().length === 0) &&
      !isValidImmutableDigest(identity.digestAlg, identity.digestHex)
    ) {
      throw new ValidationError('Release PURL identity requires a version or valid immutable digest');
    }
  } else if (identity.identityKind === 'LEGACY_COMPONENT') {
    if (identity.rawPurl !== null || identity.canonicalPurl !== null) {
      throw new ValidationError('Legacy package identity must not fabricate rawPurl or canonicalPurl');
    }
  } else {
    throw new ValidationError(`Unsupported identityKind: ${String(identity.identityKind)}`);
  }
}

function validateLotColumnBounds(lotInput: Omit<ComponentLot, 'id'> & { id?: string }): void {
  assertNonEmptyText(lotInput.lotCode, 'lotCode', 64);
  assertNonEmptyText(lotInput.partNumber, 'partNumber', 64);
  assertNonEmptyText(lotInput.partName, 'partName', 128);
  assertNonEmptyText(lotInput.supplierId, 'supplierId', 64);
  if (lotInput.firmwareVersion !== undefined) {
    validateNullableMaxLen(lotInput.firmwareVersion, 'firmwareVersion', 64);
  }
}

const PACKAGE_IDENTITY_SELECT_COLS = `lot_id, project_key, identity_kind, artifact_key_sha256, canonical_artifact_identity,
  canonical_purl, raw_purl, ecosystem, namespace, package_name, version_string, registry_origin, registry_trust,
  digest_alg, digest_hex, qualifiers_json, registry_alias`;

export async function findPackageIdentityByArtifactKey(
  artifactKeySha256: string,
  expectedCanonicalIdentity: string,
  projectKey: string,
): Promise<PackageIdentityRecord | null> {
  const scope = assertExplicitProjectScope(projectKey);
  if (!/^[a-f0-9]{64}$/.test(artifactKeySha256)) {
    throw new ValidationError('artifactKeySha256 must be a 64-char lowercase hex digest');
  }
  const res = await withSchemaRetry(() =>
    sql
      .prepare<PackageIdentityRow>(
        `SELECT ${PACKAGE_IDENTITY_SELECT_COLS} FROM rt_package_identities WHERE project_key = ? AND artifact_key_sha256 = ? LIMIT 1`,
      )
      .bindParams(scope, artifactKeySha256)
      .execute(),
  );
  const row = res.rows[0];
  if (!row) {
    return null;
  }
  if (row.canonical_artifact_identity !== expectedCanonicalIdentity) {
    throw new ValidationError(
      `Hash collision preimage mismatch in project ${scope} for ${artifactKeySha256}`,
    );
  }
  return mapPackageIdentityRow(row);
}

export async function findPackageIdentitiesByRegistryAlias(
  registryAlias: string,
  projectKey: string,
): Promise<{ matches: PackageIdentityRecord[]; ambiguous: boolean; truncated: boolean }> {
  const scope = assertExplicitProjectScope(projectKey);
  const safeAlias = assertNonEmptyText(registryAlias, 'registryAlias', PKG_IDENTITY_BOUNDS.registryAlias);
  const res = await withSchemaRetry(() =>
    sql
      .prepare<PackageIdentityRow>(
        `SELECT ${PACKAGE_IDENTITY_SELECT_COLS} FROM rt_package_identities WHERE project_key = ? AND registry_alias = ? ORDER BY lot_id ASC LIMIT 101`,
      )
      .bindParams(scope, safeAlias)
      .execute(),
  );
  const truncated = res.rows.length > 100;
  const matches = res.rows.slice(0, 100).map(mapPackageIdentityRow);
  return { matches, ambiguous: matches.length > 1, truncated };
}

export async function getPackageIdentityForLot(
  lotId: string,
  projectKey: string,
): Promise<PackageIdentityRecord | null> {
  const scope = assertExplicitProjectScope(projectKey);
  const safeLotId = assertSafeId(lotId, 'lotId');
  const idRes = await withSchemaRetry(() =>
    sql
      .prepare<PackageIdentityRow>(
        `SELECT ${PACKAGE_IDENTITY_SELECT_COLS} FROM rt_package_identities WHERE lot_id = ? AND project_key = ? LIMIT 1`,
      )
      .bindParams(safeLotId, scope)
      .execute(),
  );
  if (idRes.rows[0]) {
    return mapPackageIdentityRow(idRes.rows[0]);
  }
  const lotRes = await withSchemaRetry(() =>
    sql
      .prepare<LotRow>(
        `SELECT id, lot_code, part_number, part_name, supplier_id, firmware_version, status, unit_count, unit_cost_usd FROM rt_component_lots WHERE id = ? AND project_key = ? LIMIT 1`,
      )
      .bindParams(safeLotId, scope)
      .execute(),
  );
  const lotRow = lotRes.rows[0];
  if (!lotRow) {
    return null;
  }
  const legacyInput = buildLegacyPackageIdentity({
    id: lotRow.id,
    lotCode: lotRow.lot_code,
    partNumber: lotRow.part_number,
    partName: lotRow.part_name,
    supplierId: lotRow.supplier_id,
    firmwareVersion: lotRow.firmware_version ?? undefined,
    status: lotRow.status,
    unitCount: lotRow.unit_count,
    unitCostUsd: Number(lotRow.unit_cost_usd),
  });
  return { lotId: lotRow.id, projectKey: scope, ...legacyInput };
}

async function assertLotOwnedByProject(lotId: string, scope: string): Promise<void> {
  const ownerRes = await withSchemaRetry(() =>
    sql
      .prepare<{ project_key: string }>(`SELECT project_key FROM rt_component_lots WHERE id = ? LIMIT 1`)
      .bindParams(lotId)
      .execute(),
  );
  const owner = ownerRes.rows[0];
  if (!owner) {
    throw new ValidationError(`Referenced lot ${lotId} does not exist`);
  }
  if (!hasExactProjectScope(owner.project_key, scope)) {
    throw new ValidationError(`Cross-project conflict on rt_component_lots (${lotId})`);
  }
}

async function upsertPackageIdentityWithOutcome(
  safeLotId: string,
  identity: NormalizedPackageIdentityInput,
  scope: string,
): Promise<{ record: PackageIdentityRecord; writeOutcome: 'INSERTED' | 'UPDATED' }> {
  await assertLotOwnedByProject(safeLotId, scope);

  const existingByKey = await findPackageIdentityByArtifactKey(
    identity.artifactKeySha256,
    identity.canonicalArtifactIdentity,
    scope,
  );
  if (existingByKey && existingByKey.lotId !== safeLotId) {
    throw new ConcurrentArtifactWinnerError(existingByKey);
  }
  if (
    existingByKey &&
    existingByKey.digestHex &&
    identity.digestHex &&
    (existingByKey.digestAlg !== identity.digestAlg || existingByKey.digestHex !== identity.digestHex)
  ) {
    throw new ValidationError(`Conflicting digest provenance for ${safeLotId} in ${scope}`);
  }

  try {
    await withSchemaRetry(() =>
      sql
        .prepare(
          `INSERT INTO rt_package_identities (lot_id, project_key, identity_kind, artifact_key_sha256, canonical_artifact_identity, canonical_purl, raw_purl, ecosystem, namespace, package_name, version_string, registry_origin, registry_trust, digest_alg, digest_hex, qualifiers_json, registry_alias)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .bindParams(
          safeLotId,
          scope,
          identity.identityKind,
          identity.artifactKeySha256,
          identity.canonicalArtifactIdentity,
          identity.canonicalPurl,
          identity.rawPurl,
          identity.ecosystem,
          identity.namespace,
          identity.packageName,
          identity.versionString,
          identity.registryOrigin,
          identity.registryTrust,
          identity.digestAlg,
          identity.digestHex,
          identity.qualifiersJson,
          identity.registryAlias,
        )
        .execute(),
    );
    return { record: { lotId: safeLotId, projectKey: scope, ...identity }, writeOutcome: 'INSERTED' };
  } catch (err) {
    if (!isDuplicateKeyError(err)) {
      throw err;
    }
  }

  const ownerRes = await withSchemaRetry(() =>
    sql
      .prepare<{
        project_key: string;
        artifact_key_sha256: string;
        canonical_artifact_identity: string;
        registry_trust: RegistryTrustLevel;
        digest_alg: string | null;
        digest_hex: string | null;
      }>(
        `SELECT project_key, artifact_key_sha256, canonical_artifact_identity, registry_trust, digest_alg, digest_hex FROM rt_package_identities WHERE lot_id = ? LIMIT 1`,
      )
      .bindParams(safeLotId)
      .execute(),
  );
  const ownerRow = ownerRes.rows[0];
  if (!ownerRow) {
    // ER_DUP_ENTRY on uq_rt_pkg_id_proj_key: another lot won the same (project_key, artifact_key_sha256).
    const winner = await findPackageIdentityByArtifactKey(
      identity.artifactKeySha256,
      identity.canonicalArtifactIdentity,
      scope,
    );
    if (winner && winner.lotId !== safeLotId) {
      throw new ConcurrentArtifactWinnerError(winner);
    }
    throw new ValidationError(`Package identity contention in ${scope} for ${safeLotId}`);
  }
  if (!hasExactProjectScope(ownerRow.project_key, scope)) {
    throw new ValidationError(`Cross-project ID conflict on rt_package_identities (${safeLotId})`);
  }
  if (
    ownerRow.artifact_key_sha256 !== identity.artifactKeySha256 ||
    ownerRow.canonical_artifact_identity !== identity.canonicalArtifactIdentity
  ) {
    throw new ValidationError(`Lot ${safeLotId} is already bound to a different package identity`);
  }
  if (
    ownerRow.digest_hex &&
    identity.digestHex &&
    (ownerRow.digest_alg !== identity.digestAlg || ownerRow.digest_hex !== identity.digestHex)
  ) {
    throw new ValidationError(`Conflicting digest provenance for ${safeLotId} in ${scope}`);
  }

  const effectiveTrust: RegistryTrustLevel =
    TRUST_RANK[ownerRow.registry_trust] >= TRUST_RANK[identity.registryTrust]
      ? ownerRow.registry_trust
      : identity.registryTrust;

  const updateRes = await withSchemaRetry(() =>
    sql
      .prepare<UpdateQueryResponse>(
        `UPDATE rt_package_identities
         SET canonical_purl = ?, raw_purl = ?, registry_trust = ?, digest_alg = ?, digest_hex = ?, qualifiers_json = ?, registry_alias = ?
         WHERE lot_id = ? AND project_key = ? AND artifact_key_sha256 = ?`,
      )
      .bindParams(
        identity.canonicalPurl,
        identity.rawPurl,
        effectiveTrust,
        identity.digestAlg ?? ownerRow.digest_alg,
        identity.digestHex ?? ownerRow.digest_hex,
        identity.qualifiersJson,
        identity.registryAlias,
        safeLotId,
        scope,
        identity.artifactKeySha256,
      )
      .execute(),
  );
  if (!didConditionalUpdateMatchRow(updateRes?.rows)) {
    throw new ValidationError(`Scoped upsert failed on rt_package_identities (${safeLotId})`);
  }
  return {
    record: {
      lotId: safeLotId,
      projectKey: scope,
      ...identity,
      registryTrust: effectiveTrust,
      digestAlg: identity.digestAlg ?? ownerRow.digest_alg,
      digestHex: identity.digestHex ?? ownerRow.digest_hex,
    },
    writeOutcome: 'UPDATED',
  };
}

export async function upsertPackageIdentity(
  lotId: string,
  identity: NormalizedPackageIdentityInput,
  projectKey: string,
): Promise<PackageIdentityRecord> {
  const scope = assertExplicitProjectScope(projectKey);
  const safeLotId = assertSafeId(lotId, 'lotId');
  validatePackageIdentityInput(identity);
  const { record } = await upsertPackageIdentityWithOutcome(safeLotId, identity, scope);
  return record;
}

export async function upgradePackageRegistryTrust(
  lotId: string,
  projectKey: string,
  newTrust: RegistryTrustLevel,
): Promise<PackageIdentityRecord | null> {
  const scope = assertExplicitProjectScope(projectKey);
  const safeLotId = assertSafeId(lotId, 'lotId');
  if (!VALID_REGISTRY_TRUSTS.has(newTrust)) {
    throw new ValidationError(`Unsupported registryTrust: ${String(newTrust)}`);
  }

  const currentRes = await withSchemaRetry(() =>
    sql
      .prepare<{ ecosystem: string; registry_origin: string; registry_trust: RegistryTrustLevel }>(
        `SELECT ecosystem, registry_origin, registry_trust FROM rt_package_identities WHERE lot_id = ? AND project_key = ? LIMIT 1`,
      )
      .bindParams(safeLotId, scope)
      .execute(),
  );
  const current = currentRes.rows[0];
  if (!current) {
    return null;
  }

  if (TRUST_RANK[newTrust] < TRUST_RANK[current.registry_trust]) {
    throw new ValidationError(
      `Non-monotonic trust downgrade rejected (${current.registry_trust} -> ${newTrust})`,
    );
  }
  if (current.registry_origin === 'UNSPECIFIED' && newTrust !== 'UNKNOWN') {
    throw new ValidationError(
      `Cannot promote UNSPECIFIED registry origin to ${newTrust}`,
    );
  }
  if (newTrust === 'VERIFIED_PUBLIC' || newTrust === 'CLAIMED_PUBLIC') {
    if (!isApprovedPublicRegistryOrigin(current.ecosystem, current.registry_origin)) {
      throw new ValidationError(
        `Registry origin ${current.registry_origin} is not an approved HTTPS public origin for ${current.ecosystem}`,
      );
    }
  }

  const updateRes = await withSchemaRetry(() =>
    sql
      .prepare<UpdateQueryResponse>(
        `UPDATE rt_package_identities SET registry_trust = ? WHERE lot_id = ? AND project_key = ? AND registry_trust = ?`,
      )
      .bindParams(newTrust, safeLotId, scope, current.registry_trust)
      .execute(),
  );
  if (!didConditionalUpdateMatchRow(updateRes?.rows)) {
    throw new ValidationError(`Concurrent trust modification detected for ${safeLotId} in ${scope}`);
  }
  return getPackageIdentityForLot(safeLotId, scope);
}

async function deleteUnreferencedLosingLot(lotId: string, scope: string): Promise<void> {
  await withSchemaRetry(() =>
    sql
      .prepare(`DELETE FROM rt_component_lots WHERE id = ? AND project_key = ?`)
      .bindParams(lotId, scope)
      .execute(),
  );
}

export async function upsertLotWithIdentity(
  lotInput: Omit<ComponentLot, 'id'> & { id?: string },
  identity: NormalizedPackageIdentityInput,
  projectKey: string,
): Promise<LotWithIdentityResult> {
  const scope = assertExplicitProjectScope(projectKey);
  validateLotColumnBounds(lotInput);
  validatePackageIdentityInput(identity);

  const explicitLotId = lotInput.id ? assertSafeId(lotInput.id, 'lotId') : null;
  if (explicitLotId) {
    const boundRes = await withSchemaRetry(() =>
      sql
        .prepare<{ project_key: string; artifact_key_sha256: string; canonical_artifact_identity: string }>(
          `SELECT project_key, artifact_key_sha256, canonical_artifact_identity FROM rt_package_identities WHERE lot_id = ? LIMIT 1`,
        )
        .bindParams(explicitLotId)
        .execute(),
    );
    const bound = boundRes.rows[0];
    if (bound) {
      if (!hasExactProjectScope(bound.project_key, scope)) {
        throw new ValidationError(`Cross-project ID conflict on rt_package_identities (${explicitLotId})`);
      }
      if (
        bound.artifact_key_sha256 !== identity.artifactKeySha256 ||
        bound.canonical_artifact_identity !== identity.canonicalArtifactIdentity
      ) {
        throw new ValidationError(
          `Existing lot ${explicitLotId} is already bound to a different package identity`,
        );
      }
    }
  }

  const existingIdentity = await findPackageIdentityByArtifactKey(
    identity.artifactKeySha256,
    identity.canonicalArtifactIdentity,
    scope,
  );
  if (existingIdentity && explicitLotId && existingIdentity.lotId !== explicitLotId) {
    throw new ValidationError(
      `Package identity already bound to lot ${existingIdentity.lotId}; cannot rebind to ${explicitLotId}`,
    );
  }

  const candidateId = existingIdentity
    ? existingIdentity.lotId
    : explicitLotId ?? buildScopedPackageLotId(scope, identity.canonicalArtifactIdentity);

  let orphanedLotPrior = false;
  if (!existingIdentity) {
    const existingLotRes = await withSchemaRetry(() =>
      sql
        .prepare<{ project_key: string; lot_code: string; part_number: string }>(
          `SELECT project_key, lot_code, part_number FROM rt_component_lots WHERE id = ? LIMIT 1`,
        )
        .bindParams(candidateId)
        .execute(),
    );
    const existingLot = existingLotRes.rows[0];
    if (existingLot) {
      if (!hasExactProjectScope(existingLot.project_key, scope)) {
        throw new ValidationError(`Cross-project ID conflict on rt_component_lots (${candidateId})`);
      }
      if (
        explicitLotId &&
        identity.identityKind === 'PURL' &&
        (existingLot.part_number !== lotInput.partNumber || existingLot.lot_code !== lotInput.lotCode)
      ) {
        throw new ValidationError(
          `Existing unlinked lot ${explicitLotId} does not match incoming component coordinates`,
        );
      }
      orphanedLotPrior = true;
    }
  }

  const lotCreatedFreshly = !existingIdentity && !orphanedLotPrior;
  const targetLot: ComponentLot = { ...lotInput, id: candidateId };
  await upsertLot(targetLot, scope);

  try {
    const { record: savedIdentity, writeOutcome } = await upsertPackageIdentityWithOutcome(
      candidateId,
      identity,
      scope,
    );
    const resolution: LotIdentityResolution = existingIdentity
      ? 'REUSED_EXISTING'
      : writeOutcome === 'UPDATED'
        ? 'CONCURRENT_WINNER'
        : orphanedLotPrior
          ? 'RECONCILED_PARTIAL'
          : 'CREATED';
    return { lot: targetLot, identity: savedIdentity, resolution };
  } catch (err) {
    if (err instanceof ConcurrentArtifactWinnerError) {
      if (lotCreatedFreshly) {
        try {
          await deleteUnreferencedLosingLot(candidateId, scope);
        } catch (cleanupErr) {
          throw new PartialLotIdentityWriteError(candidateId, scope, cleanupErr);
        }
      }
      const winnerLot: ComponentLot = { ...lotInput, id: err.winningIdentity.lotId };
      try {
        await upsertLot(winnerLot, scope);
        const { record: reconciledWinner } = await upsertPackageIdentityWithOutcome(
          winnerLot.id,
          identity,
          scope,
        );
        return { lot: winnerLot, identity: reconciledWinner, resolution: 'CONCURRENT_WINNER' };
      } catch (reconcileErr) {
        throw new PartialLotIdentityWriteError(winnerLot.id, scope, reconcileErr);
      }
    }
    console.warn('[RecallTwin] Lot created/updated before package identity persistence failed', {
      projectKey: scope,
      lotId: candidateId,
      reason: err instanceof Error ? err.message : 'unknown error',
    });
    throw new PartialLotIdentityWriteError(candidateId, scope, err);
  }
}

interface SbomDocumentRow {
  id: string;
  project_key: string;
  bom_format: 'CycloneDX';
  spec_version: '1.4' | '1.5' | '1.6';
  serial_number: string | null;
  bom_version: number;
  payload_sha256: string;
  lifecycle_state: SbomLifecycleState;
  component_count: number;
  edge_count: number;
  error_summary: string | null;
  ingested_by: string;
  created_at: string;
  updated_at: string;
}

interface SbomComponentRow {
  membership_key: string;
  project_key: string;
  sbom_id: string;
  lot_id: string;
  bom_ref: string | null;
  component_role: 'ROOT' | 'COMPONENT';
  component_type: string;
  raw_purl: string | null;
}

interface EdgeEvidenceRow {
  evidence_key: string;
  project_key: string;
  edge_key: string;
  sbom_id: string;
  source_id: string;
  target_id: string;
  relation: GraphRelation;
  observed_at: string;
}

function mapSbomDocumentRow(row: SbomDocumentRow): SbomDocumentRecord {
  return {
    id: row.id,
    projectKey: row.project_key,
    bomFormat: row.bom_format,
    specVersion: row.spec_version,
    serialNumber: row.serial_number,
    bomVersion: Number(row.bom_version),
    payloadSha256: row.payload_sha256,
    lifecycleState: row.lifecycle_state,
    componentCount: Number(row.component_count),
    edgeCount: Number(row.edge_count),
    errorSummary: row.error_summary,
    ingestedBy: row.ingested_by,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export async function getComponentLotById(
  lotId: string,
  projectKey: string,
): Promise<ComponentLot | null> {
  const scope = assertExplicitProjectScope(projectKey);
  const safeLotId = assertSafeId(lotId, 'lotId');
  const res = await withSchemaRetry(() =>
    sql
      .prepare<LotRow>(
        `SELECT id, lot_code, part_number, part_name, supplier_id, firmware_version, status, unit_count, unit_cost_usd FROM rt_component_lots WHERE id = ? AND project_key = ? LIMIT 1`,
      )
      .bindParams(safeLotId, scope)
      .execute(),
  );
  const row = res.rows[0];
  if (!row) {
    return null;
  }
  return {
    id: row.id,
    lotCode: row.lot_code,
    partNumber: row.part_number,
    partName: row.part_name,
    supplierId: row.supplier_id,
    firmwareVersion: row.firmware_version ?? undefined,
    status: row.status,
    unitCount: Number(row.unit_count),
    unitCostUsd: Number(row.unit_cost_usd),
  };
}

export async function findProjectAssemblyByName(
  name: string,
  projectKey: string,
): Promise<Assembly | null> {
  const scope = assertExplicitProjectScope(projectKey);
  const safeName = assertNonEmptyText(name, 'assemblyName', 128);
  const res = await withSchemaRetry(() =>
    sql
      .prepare<AssemblyRow>(
        `SELECT id, name, product_line, regulated_standard, sla_penalty_per_day_usd FROM rt_assemblies WHERE project_key = ? AND LOWER(name) = LOWER(?) LIMIT 1`,
      )
      .bindParams(scope, safeName)
      .execute(),
  );
  const row = res.rows[0];
  if (!row) {
    return null;
  }
  return {
    id: row.id,
    name: row.name,
    productLine: row.product_line,
    regulatedStandard: row.regulated_standard,
    slaPenaltyPerDayUsd: Number(row.sla_penalty_per_day_usd),
    lotIds: [],
  };
}

export async function findSbomDocumentByPayloadHash(
  payloadSha256: string,
  projectKey: string,
): Promise<SbomDocumentRecord | null> {
  const scope = assertExplicitProjectScope(projectKey);
  if (!/^[a-f0-9]{64}$/.test(payloadSha256)) {
    throw new ValidationError('payloadSha256 must be a 64-char lowercase hex digest');
  }
  const res = await withSchemaRetry(() =>
    sql
      .prepare<SbomDocumentRow>(
        `SELECT id, project_key, bom_format, spec_version, serial_number, bom_version, payload_sha256, lifecycle_state, component_count, edge_count, error_summary, ingested_by, created_at, updated_at
         FROM rt_sbom_documents WHERE project_key = ? AND payload_sha256 = ? LIMIT 1`,
      )
      .bindParams(scope, payloadSha256)
      .execute(),
  );
  return res.rows[0] ? mapSbomDocumentRow(res.rows[0]) : null;
}

export class SbomAlreadyCompletedError extends Error {
  readonly completedDoc: SbomDocumentRecord;

  constructor(completedDoc: SbomDocumentRecord) {
    super(`SBOM document ${completedDoc.id} in ${completedDoc.projectKey} is already COMPLETED`);
    this.name = 'SbomAlreadyCompletedError';
    this.completedDoc = completedDoc;
  }
}

export async function findSbomDocumentBySerialAndVersion(
  serialNumber: string,
  bomVersion: number,
  projectKey: string,
): Promise<SbomDocumentRecord | null> {
  const scope = assertExplicitProjectScope(projectKey);
  const safeSerial = assertNonEmptyText(serialNumber, 'serialNumber', 150);
  const res = await withSchemaRetry(() =>
    sql
      .prepare<SbomDocumentRow>(
        `SELECT id, project_key, bom_format, spec_version, serial_number, bom_version, payload_sha256, lifecycle_state, component_count, edge_count, error_summary, ingested_by, created_at, updated_at
         FROM rt_sbom_documents WHERE project_key = ? AND serial_number = ? AND bom_version = ? LIMIT 1`,
      )
      .bindParams(scope, safeSerial, bomVersion)
      .execute(),
  );
  return res.rows[0] ? mapSbomDocumentRow(res.rows[0]) : null;
}

export async function createOrBeginSbomDocument(params: {
  projectKey: string;
  specVersion: '1.4' | '1.5' | '1.6';
  serialNumber: string | null;
  bomVersion: number;
  payloadSha256: string;
  componentCount: number;
  edgeCount: number;
  ingestedBy: string;
}): Promise<{ doc: SbomDocumentRecord; action: 'STARTED' | 'RETRY_RESUME' | 'ALREADY_COMPLETED' }> {
  const scope = assertExplicitProjectScope(params.projectKey);
  if (!/^[a-f0-9]{64}$/.test(params.payloadSha256)) {
    throw new ValidationError('payloadSha256 must be a 64-char lowercase hex digest');
  }
  const actor = assertNonEmptyText(params.ingestedBy, 'ingestedBy', 128);
  const serial = params.serialNumber !== null ? assertNonEmptyText(params.serialNumber, 'serialNumber', 150) : null;

  await ensureSbomSchemaReady();

  const existing = await findSbomDocumentByPayloadHash(params.payloadSha256, scope);
  if (existing) {
    if (existing.lifecycleState === 'COMPLETED') {
      return { doc: existing, action: 'ALREADY_COMPLETED' };
    }
    try {
      const resumed = await updateSbomDocumentLifecycle(
        existing.id,
        scope,
        'PROCESSING',
        0,
        0,
        null,
      );
      return { doc: resumed, action: 'RETRY_RESUME' };
    } catch (err) {
      if (err instanceof SbomAlreadyCompletedError) {
        return { doc: err.completedDoc, action: 'ALREADY_COMPLETED' };
      }
      throw err;
    }
  }

  if (serial !== null) {
    const serialConflict = await findSbomDocumentBySerialAndVersion(serial, params.bomVersion, scope);
    if (serialConflict && serialConflict.payloadSha256 !== params.payloadSha256) {
      throw new ValidationError(
        `Conflicting CycloneDX payload hash for existing serialNumber and version in ${scope}`,
      );
    }
  }

  const now = new Date().toISOString();
  const scopeSlug = scope.toLowerCase().replace(/[^a-z0-9_]/g, '').slice(0, 12);
  const scopedPayloadHash = createHash('sha256')
    .update(`${scope}:${params.payloadSha256}`, 'utf8')
    .digest('hex')
    .slice(0, 20);
  const docId = `sbom-${scopeSlug}-${scopedPayloadHash}`;

  try {
    await withSchemaRetry(() =>
      sql
        .prepare(
          `INSERT INTO rt_sbom_documents (id, project_key, bom_format, spec_version, serial_number, bom_version, payload_sha256, lifecycle_state, component_count, edge_count, error_summary, ingested_by, created_at, updated_at)
           VALUES (?, ?, 'CycloneDX', ?, ?, ?, ?, 'RECEIVED', ?, ?, NULL, ?, ?, ?)`,
        )
        .bindParams(
          docId,
          scope,
          params.specVersion,
          serial,
          params.bomVersion,
          params.payloadSha256,
          params.componentCount,
          params.edgeCount,
          actor,
          now,
          now,
        )
        .execute(),
    );
  } catch (err) {
    if (!isDuplicateKeyError(err)) {
      throw err;
    }
    const raced = await findSbomDocumentByPayloadHash(params.payloadSha256, scope);
    if (raced) {
      if (raced.lifecycleState === 'COMPLETED') {
        return { doc: raced, action: 'ALREADY_COMPLETED' };
      }
      try {
        const resumed = await updateSbomDocumentLifecycle(raced.id, scope, 'PROCESSING', 0, 0, null);
        return { doc: resumed, action: 'RETRY_RESUME' };
      } catch (resumeErr) {
        if (resumeErr instanceof SbomAlreadyCompletedError) {
          return { doc: resumeErr.completedDoc, action: 'ALREADY_COMPLETED' };
        }
        throw resumeErr;
      }
    }
    if (serial !== null) {
      const serialConflict = await findSbomDocumentBySerialAndVersion(serial, params.bomVersion, scope);
      if (serialConflict && serialConflict.payloadSha256 !== params.payloadSha256) {
        throw new ValidationError(
          `Conflicting CycloneDX payload hash for existing serialNumber and version in ${scope}`,
        );
      }
    }
    throw new ValidationError(`SBOM document ID contention in ${scope} for ${docId}`);
  }

  try {
    const processingDoc = await updateSbomDocumentLifecycle(
      docId,
      scope,
      'PROCESSING',
      0,
      0,
      null,
    );
    return { doc: processingDoc, action: 'STARTED' };
  } catch (err) {
    if (err instanceof SbomAlreadyCompletedError) {
      return { doc: err.completedDoc, action: 'ALREADY_COMPLETED' };
    }
    throw err;
  }
}

export async function updateSbomDocumentLifecycle(
  sbomId: string,
  projectKey: string,
  lifecycleState: SbomLifecycleState,
  componentCount: number,
  edgeCount: number,
  errorSummary: string | null,
): Promise<SbomDocumentRecord> {
  const scope = assertExplicitProjectScope(projectKey);
  const safeId = assertSafeId(sbomId, 'sbomId');
  const safeErr =
    errorSummary !== null ? assertNonEmptyText(errorSummary, 'errorSummary', 512) : null;
  const updatedAt = new Date().toISOString();

  const updateRes = await withSchemaRetry(() =>
    sql
      .prepare<UpdateQueryResponse>(
        `UPDATE rt_sbom_documents
         SET lifecycle_state = ?, component_count = ?, edge_count = ?, error_summary = ?, updated_at = ?
         WHERE id = ? AND project_key = ? AND lifecycle_state <> 'COMPLETED'`,
      )
      .bindParams(
        lifecycleState,
        componentCount,
        edgeCount,
        safeErr,
        updatedAt,
        safeId,
        scope,
      )
      .execute(),
  );
  const res = await withSchemaRetry(() =>
    sql
      .prepare<SbomDocumentRow>(
        `SELECT id, project_key, bom_format, spec_version, serial_number, bom_version, payload_sha256, lifecycle_state, component_count, edge_count, error_summary, ingested_by, created_at, updated_at
         FROM rt_sbom_documents WHERE id = ? AND project_key = ? LIMIT 1`,
      )
      .bindParams(safeId, scope)
      .execute(),
  );
  const currentRow = res.rows[0];
  if (!didConditionalUpdateMatchRow(updateRes?.rows)) {
    if (currentRow && currentRow.lifecycle_state === 'COMPLETED') {
      throw new SbomAlreadyCompletedError(mapSbomDocumentRow(currentRow));
    }
    throw new ValidationError(`SBOM document ${safeId} not found in project ${scope}`);
  }
  if (!currentRow) {
    throw new ValidationError(`SBOM document ${safeId} missing after update in ${scope}`);
  }
  return mapSbomDocumentRow(currentRow);
}

export async function upsertSbomComponentMembership(
  input: {
    sbomId: string;
    lotId: string;
    bomRef: string | null;
    slotIndex: number;
    componentRole: 'ROOT' | 'COMPONENT';
    componentType: string;
    rawPurl: string | null;
  },
  projectKey: string,
): Promise<SbomComponentMembershipRecord> {
  const scope = assertExplicitProjectScope(projectKey);
  const safeSbomId = assertSafeId(input.sbomId, 'sbomId');
  const safeLotId = assertSafeId(input.lotId, 'lotId');
  const safeType = assertNonEmptyText(input.componentType, 'componentType', 32);
  const safeBomRef = input.bomRef !== null ? assertNonEmptyText(input.bomRef, 'bomRef', 255) : null;
  validateNullableMaxLen(input.rawPurl, 'rawPurl', PKG_IDENTITY_BOUNDS.rawPurl);

  const docRes = await withSchemaRetry(() =>
    sql
      .prepare<{ project_key: string }>(`SELECT project_key FROM rt_sbom_documents WHERE id = ? LIMIT 1`)
      .bindParams(safeSbomId)
      .execute(),
  );
  if (!docRes.rows[0] || !hasExactProjectScope(docRes.rows[0].project_key, scope)) {
    throw new ValidationError(`SBOM document ${safeSbomId} missing or outside project ${scope}`);
  }
  await assertLotOwnedByProject(safeLotId, scope);

  const refDiscriminator = safeBomRef ?? `slot:${input.slotIndex}`;
  const membershipKey = createHash('sha256')
    .update(`${scope}:${safeSbomId}:${safeLotId}:${refDiscriminator}`, 'utf8')
    .digest('hex');

  try {
    await withSchemaRetry(() =>
      sql
        .prepare(
          `INSERT INTO rt_sbom_components (membership_key, project_key, sbom_id, lot_id, bom_ref, component_role, component_type, raw_purl)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .bindParams(
          membershipKey,
          scope,
          safeSbomId,
          safeLotId,
          safeBomRef,
          input.componentRole,
          safeType,
          input.rawPurl,
        )
        .execute(),
    );
  } catch (err) {
    if (!isDuplicateKeyError(err)) {
      throw err;
    }
    const existingRes = await withSchemaRetry(() =>
      sql
        .prepare<{ project_key: string; sbom_id: string; lot_id: string }>(
          `SELECT project_key, sbom_id, lot_id FROM rt_sbom_components WHERE membership_key = ? LIMIT 1`,
        )
        .bindParams(membershipKey)
        .execute(),
    );
    const existing = existingRes.rows[0];
    if (
      !existing ||
      !hasExactProjectScope(existing.project_key, scope) ||
      existing.sbom_id !== safeSbomId ||
      existing.lot_id !== safeLotId
    ) {
      throw new ValidationError(`SBOM component membership conflict for ${safeSbomId} in ${scope}`);
    }
  }

  return {
    membershipKey,
    projectKey: scope,
    sbomId: safeSbomId,
    lotId: safeLotId,
    bomRef: safeBomRef,
    componentRole: input.componentRole,
    componentType: safeType,
    rawPurl: input.rawPurl,
  };
}

function buildCanonicalEdgeKey(edge: LotEdge, scope: string): string {
  const rawKey = `${scope}:${edge.sourceId}:${edge.relation}:${edge.targetId}`;
  return rawKey.length <= 160
    ? rawKey
    : `${rawKey.slice(0, 140)}-${createHash('sha256').update(rawKey).digest('hex').slice(0, 16)}`;
}

/**
 * Inserts an SBOM-derived graph edge ONLY if absent in rt_lot_edges (never modifying or
 * deleting legacy/manual edges) and records idempotent source evidence in rt_edge_evidence.
 */
export async function ensureScopedEdgeWithEvidence(
  edge: LotEdge,
  sbomId: string,
  projectKey: string,
): Promise<EdgeEvidenceRecord> {
  const scope = assertExplicitProjectScope(projectKey);
  const safeSbomId = assertSafeId(sbomId, 'sbomId');
  const safeSource = assertSafeId(edge.sourceId, 'sourceId');
  const safeTarget = assertSafeId(edge.targetId, 'targetId');
  const edgeKey = buildCanonicalEdgeKey({ ...edge, sourceId: safeSource, targetId: safeTarget }, scope);

  try {
    await withSchemaRetry(() =>
      sql
        .prepare(
          `INSERT INTO rt_lot_edges (edge_key, source_id, target_id, relation, project_key) VALUES (?, ?, ?, ?, ?)`,
        )
        .bindParams(edgeKey, safeSource, safeTarget, edge.relation, scope)
        .execute(),
    );
  } catch (err) {
    if (!isDuplicateKeyError(err)) {
      throw err;
    }
    const edgeOwner = await withSchemaRetry(() =>
      sql
        .prepare<{ project_key: string }>(`SELECT project_key FROM rt_lot_edges WHERE edge_key = ? LIMIT 1`)
        .bindParams(edgeKey)
        .execute(),
    );
    if (!edgeOwner.rows[0] || !hasExactProjectScope(edgeOwner.rows[0].project_key, scope)) {
      throw new ValidationError(`Cross-project ID conflict on rt_lot_edges (${edgeKey})`);
    }
  }

  const evidenceKey = createHash('sha256')
    .update(`${scope}:${safeSbomId}:${edgeKey}`, 'utf8')
    .digest('hex');
  const observedAt = new Date().toISOString();

  try {
    await withSchemaRetry(() =>
      sql
        .prepare(
          `INSERT INTO rt_edge_evidence (evidence_key, project_key, edge_key, sbom_id, source_id, target_id, relation, observed_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .bindParams(evidenceKey, scope, edgeKey, safeSbomId, safeSource, safeTarget, edge.relation, observedAt)
        .execute(),
    );
  } catch (err) {
    if (!isDuplicateKeyError(err)) {
      throw err;
    }
    const evOwner = await withSchemaRetry(() =>
      sql
        .prepare<{ project_key: string }>(
          `SELECT project_key FROM rt_edge_evidence WHERE evidence_key = ? LIMIT 1`,
        )
        .bindParams(evidenceKey)
        .execute(),
    );
    if (!evOwner.rows[0] || !hasExactProjectScope(evOwner.rows[0].project_key, scope)) {
      throw new ValidationError(`Cross-project conflict on rt_edge_evidence (${evidenceKey})`);
    }
  }

  return {
    evidenceKey,
    projectKey: scope,
    edgeKey,
    sbomId: safeSbomId,
    sourceId: safeSource,
    targetId: safeTarget,
    relation: edge.relation,
    observedAt,
  };
}

export async function listSbomComponentMemberships(
  sbomId: string,
  projectKey: string,
): Promise<SbomComponentMembershipRecord[]> {
  const scope = assertExplicitProjectScope(projectKey);
  const safeSbomId = assertSafeId(sbomId, 'sbomId');
  const res = await withSchemaRetry(() =>
    sql
      .prepare<SbomComponentRow>(
        `SELECT membership_key, project_key, sbom_id, lot_id, bom_ref, component_role, component_type, raw_purl
         FROM rt_sbom_components WHERE project_key = ? AND sbom_id = ? ORDER BY membership_key ASC LIMIT 100`,
      )
      .bindParams(scope, safeSbomId)
      .execute(),
  );
  return res.rows.map((r) => ({
    membershipKey: r.membership_key,
    projectKey: r.project_key,
    sbomId: r.sbom_id,
    lotId: r.lot_id,
    bomRef: r.bom_ref,
    componentRole: r.component_role,
    componentType: r.component_type,
    rawPurl: r.raw_purl,
  }));
}

export async function listEdgeEvidenceForSbom(
  sbomId: string,
  projectKey: string,
): Promise<EdgeEvidenceRecord[]> {
  const scope = assertExplicitProjectScope(projectKey);
  const safeSbomId = assertSafeId(sbomId, 'sbomId');
  const res = await withSchemaRetry(() =>
    sql
      .prepare<EdgeEvidenceRow>(
        `SELECT evidence_key, project_key, edge_key, sbom_id, source_id, target_id, relation, observed_at
         FROM rt_edge_evidence WHERE project_key = ? AND sbom_id = ? ORDER BY evidence_key ASC LIMIT 200`,
      )
      .bindParams(scope, safeSbomId)
      .execute(),
  );
  return res.rows.map((r) => ({
    evidenceKey: r.evidence_key,
    projectKey: r.project_key,
    edgeKey: r.edge_key,
    sbomId: r.sbom_id,
    sourceId: r.source_id,
    targetId: r.target_id,
    relation: r.relation,
    observedAt: r.observed_at,
  }));
}

/**
 * Lists project-scoped package identities anchored in rt_component_lots (bounded for Forge SQL quota).
 */
export async function listProjectPackageIdentities(
  projectKey: string,
  limit = 500,
): Promise<PackageIdentityRecord[]> {
  const scope = assertExplicitProjectScope(projectKey);
  const boundedLimit = clampPositiveInt(limit, 500, 500);
  const res = await withSchemaRetry(() =>
    sql
      .prepare<PackageIdentityRow>(
        `SELECT ${PACKAGE_IDENTITY_SELECT_COLS} FROM rt_package_identities WHERE project_key = ? ORDER BY lot_id ASC LIMIT ${boundedLimit}`,
      )
      .bindParams(scope)
      .execute(),
  );
  return res.rows.map(mapPackageIdentityRow);
}

/**
 * Lists persisted CycloneDX SBOM documents for the authorized Jira project, newest updates first.
 */
export async function listProjectSbomDocuments(
  projectKey: string,
  limit = 25,
): Promise<SbomDocumentRecord[]> {
  const scope = assertExplicitProjectScope(projectKey);
  const boundedLimit = clampPositiveInt(limit, 25, 50);
  const res = await withSchemaRetry(() =>
    sql
      .prepare<SbomDocumentRow>(
        `SELECT id, project_key, bom_format, spec_version, serial_number, bom_version, payload_sha256,
                lifecycle_state, component_count, edge_count, error_summary, ingested_by, created_at, updated_at
         FROM rt_sbom_documents WHERE project_key = ? ORDER BY updated_at DESC, id ASC LIMIT ${boundedLimit}`,
      )
      .bindParams(scope)
      .execute(),
  );
  return res.rows.map(mapSbomDocumentRow);
}

/**
 * Lists project-scoped SBOM component memberships for dashboard provenance mapping.
 */
export async function listProjectSbomComponents(
  projectKey: string,
  limit = 500,
): Promise<SbomComponentMembershipRecord[]> {
  const scope = assertExplicitProjectScope(projectKey);
  const boundedLimit = clampPositiveInt(limit, 500, 500);
  const res = await withSchemaRetry(() =>
    sql
      .prepare<SbomComponentRow>(
        `SELECT membership_key, project_key, sbom_id, lot_id, bom_ref, component_role, component_type, raw_purl
         FROM rt_sbom_components WHERE project_key = ? ORDER BY sbom_id DESC, membership_key ASC LIMIT ${boundedLimit}`,
      )
      .bindParams(scope)
      .execute(),
  );
  return res.rows.map((r) => ({
    membershipKey: r.membership_key,
    projectKey: r.project_key,
    sbomId: r.sbom_id,
    lotId: r.lot_id,
    bomRef: r.bom_ref,
    componentRole: r.component_role,
    componentType: r.component_type,
    rawPurl: r.raw_purl,
  }));
}

/**
 * Lists project-scoped SBOM edge provenance records linking dependencies to asserting documents.
 */
export async function listProjectEdgeEvidence(
  projectKey: string,
  limit = 500,
): Promise<EdgeEvidenceRecord[]> {
  const scope = assertExplicitProjectScope(projectKey);
  const boundedLimit = clampPositiveInt(limit, 500, 500);
  const res = await withSchemaRetry(() =>
    sql
      .prepare<EdgeEvidenceRow>(
        `SELECT evidence_key, project_key, edge_key, sbom_id, source_id, target_id, relation, observed_at
         FROM rt_edge_evidence WHERE project_key = ? ORDER BY observed_at DESC, evidence_key ASC LIMIT ${boundedLimit}`,
      )
      .bindParams(scope)
      .execute(),
  );
  return res.rows.map((r) => ({
    evidenceKey: r.evidence_key,
    projectKey: r.project_key,
    edgeKey: r.edge_key,
    sbomId: r.sbom_id,
    sourceId: r.source_id,
    targetId: r.target_id,
    relation: r.relation,
    observedAt: r.observed_at,
  }));
}

/**
 * Bulk-reads verified package identities in a single project-scoped query (max 50 hashes)
 * and verifies SHA-256 preimage equality on every match.
 */
export async function findProjectPackageIdentitiesByHashes(
  expectedByHash: ReadonlyMap<string, string>,
  projectKey: string,
): Promise<Map<string, PackageIdentityRecord>> {
  const scope = assertExplicitProjectScope(projectKey);
  const hashes = Array.from(expectedByHash.keys());
  const out = new Map<string, PackageIdentityRecord>();
  if (hashes.length === 0) {
    return out;
  }
  if (hashes.length > 50) {
    throw new ValidationError('Bulk package identity lookup exceeds max bound of 50');
  }
  for (const h of hashes) {
    if (!/^[a-f0-9]{64}$/.test(h)) {
      throw new ValidationError('artifactKeySha256 must be a 64-char lowercase hex digest');
    }
  }
  const placeholders = hashes.map(() => '?').join(', ');
  const res = await withSchemaRetry(() =>
    sql
      .prepare<PackageIdentityRow>(
        `SELECT ${PACKAGE_IDENTITY_SELECT_COLS} FROM rt_package_identities WHERE project_key = ? AND artifact_key_sha256 IN (${placeholders}) LIMIT ${hashes.length}`,
      )
      .bindParams(scope, ...hashes)
      .execute(),
  );
  for (const row of res.rows) {
    const expectedCanonical = expectedByHash.get(row.artifact_key_sha256);
    if (expectedCanonical !== undefined && row.canonical_artifact_identity !== expectedCanonical) {
      throw new ValidationError(
        `Hash collision preimage mismatch in project ${scope} for ${row.artifact_key_sha256}`,
      );
    }
    out.set(row.artifact_key_sha256, mapPackageIdentityRow(row));
  }
  return out;
}

/**
 * Bulk-reads project-scoped rt_component_lots rows (max 50 IDs).
 */
export async function getProjectComponentLotsByIds(
  lotIds: readonly string[],
  projectKey: string,
): Promise<Map<string, ComponentLot>> {
  const scope = assertExplicitProjectScope(projectKey);
  const out = new Map<string, ComponentLot>();
  if (lotIds.length === 0) {
    return out;
  }
  if (lotIds.length > 50) {
    throw new ValidationError('Bulk lot lookup exceeds max bound of 50');
  }
  const safeIds = lotIds.map((id) => assertSafeId(id, 'lotId'));
  const placeholders = safeIds.map(() => '?').join(', ');
  const res = await withSchemaRetry(() =>
    sql
      .prepare<LotRow>(
        `SELECT id, lot_code, part_number, part_name, supplier_id, firmware_version, status, unit_count, unit_cost_usd
         FROM rt_component_lots WHERE project_key = ? AND id IN (${placeholders}) LIMIT ${safeIds.length}`,
      )
      .bindParams(scope, ...safeIds)
      .execute(),
  );
  for (const r of res.rows) {
    out.set(r.id, {
      id: r.id,
      lotCode: r.lot_code,
      partNumber: r.part_number,
      partName: r.part_name,
      supplierId: r.supplier_id,
      firmwareVersion: r.firmware_version ?? undefined,
      status: r.status,
      unitCount: Number(r.unit_count),
      unitCostUsd: Number(r.unit_cost_usd),
    });
  }
  return out;
}

/**
 * Fast project-verified persistence for an SBOM component whose identity/lot lookup was already
 * performed in the same scoped ingestion run; falls back to full upsertLotWithIdentity on any
 * duplicate/race condition or metadata change.
 */
export async function persistVerifiedSbomComponentLotAndIdentity(params: {
  lotInput: Omit<ComponentLot, 'id'>;
  identity: NormalizedPackageIdentityInput;
  projectKey: string;
  existingIdentity: PackageIdentityRecord | null;
  existingLot: ComponentLot | null;
}): Promise<LotWithIdentityResult> {
  const scope = assertExplicitProjectScope(params.projectKey);
  validateLotColumnBounds(params.lotInput);
  validatePackageIdentityInput(params.identity);

  if (params.existingIdentity && params.existingLot) {
    const existing = params.existingIdentity;
    if (
      existing.digestHex &&
      params.identity.digestHex &&
      (existing.digestAlg !== params.identity.digestAlg || existing.digestHex !== params.identity.digestHex)
    ) {
      throw new ValidationError(`Conflicting digest provenance for ${existing.lotId} in ${scope}`);
    }
    const needsDigestBackfill = !existing.digestHex && Boolean(params.identity.digestHex);
    const needsRawPurlUpdate = existing.rawPurl !== params.identity.rawPurl;
    if (!needsDigestBackfill && !needsRawPurlUpdate) {
      return { lot: params.existingLot, identity: existing, resolution: 'REUSED_EXISTING' };
    }
    const mergedAlg = params.identity.digestAlg ?? existing.digestAlg;
    const mergedHex = params.identity.digestHex ?? existing.digestHex;
    const updateRes = await withSchemaRetry(() =>
      sql
        .prepare<UpdateQueryResponse>(
          `UPDATE rt_package_identities SET raw_purl = ?, digest_alg = ?, digest_hex = ? WHERE lot_id = ? AND project_key = ? AND artifact_key_sha256 = ?`,
        )
        .bindParams(params.identity.rawPurl, mergedAlg, mergedHex, existing.lotId, scope, existing.artifactKeySha256)
        .execute(),
    );
    if (!didConditionalUpdateMatchRow(updateRes?.rows)) {
      return upsertLotWithIdentity({ ...params.lotInput, id: existing.lotId }, params.identity, scope);
    }
    return {
      lot: params.existingLot,
      identity: { ...existing, rawPurl: params.identity.rawPurl, digestAlg: mergedAlg, digestHex: mergedHex },
      resolution: 'REUSED_EXISTING',
    };
  }

  const candidateId = params.existingIdentity?.lotId ?? buildScopedPackageLotId(scope, params.identity.canonicalArtifactIdentity);
  const targetLot: ComponentLot = { ...params.lotInput, id: candidateId };
  try {
    await withSchemaRetry(() =>
      sql
        .prepare(
          `INSERT INTO rt_component_lots (id, lot_code, part_number, part_name, supplier_id, firmware_version, status, unit_count, unit_cost_usd, project_key)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .bindParams(
          targetLot.id,
          targetLot.lotCode,
          targetLot.partNumber,
          targetLot.partName,
          targetLot.supplierId,
          targetLot.firmwareVersion ?? null,
          targetLot.status,
          targetLot.unitCount,
          targetLot.unitCostUsd,
          scope,
        )
        .execute(),
    );
  } catch (err) {
    if (!isDuplicateKeyError(err)) {
      throw err;
    }
    return upsertLotWithIdentity(params.lotInput, params.identity, scope);
  }

  try {
    await withSchemaRetry(() =>
      sql
        .prepare(
          `INSERT INTO rt_package_identities (lot_id, project_key, identity_kind, artifact_key_sha256, canonical_artifact_identity, canonical_purl, raw_purl, ecosystem, namespace, package_name, version_string, registry_origin, registry_trust, digest_alg, digest_hex, qualifiers_json, registry_alias)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .bindParams(
          targetLot.id,
          scope,
          params.identity.identityKind,
          params.identity.artifactKeySha256,
          params.identity.canonicalArtifactIdentity,
          params.identity.canonicalPurl,
          params.identity.rawPurl,
          params.identity.ecosystem,
          params.identity.namespace,
          params.identity.packageName,
          params.identity.versionString,
          params.identity.registryOrigin,
          params.identity.registryTrust,
          params.identity.digestAlg,
          params.identity.digestHex,
          params.identity.qualifiersJson,
          params.identity.registryAlias,
        )
        .execute(),
    );
    return {
      lot: targetLot,
      identity: { lotId: targetLot.id, projectKey: scope, ...params.identity },
      resolution: 'CREATED',
    };
  } catch (err) {
    if (isDuplicateKeyError(err)) {
      try {
        await deleteUnreferencedLosingLot(targetLot.id, scope);
      } catch (cleanupErr) {
        throw new PartialLotIdentityWriteError(targetLot.id, scope, cleanupErr);
      }
      return upsertLotWithIdentity(params.lotInput, params.identity, scope);
    }
    throw new PartialLotIdentityWriteError(targetLot.id, scope, err);
  }
}

/**
 * Batch-inserts SBOM component memberships for a verified project SBOM (up to 50 items),
 * falling back to per-row idempotent upsert on ER_DUP_ENTRY retries.
 */
export async function upsertSbomComponentMembershipsBatch(
  entries: ReadonlyArray<{
    sbomId: string;
    lotId: string;
    bomRef: string | null;
    slotIndex: number;
    componentRole: 'ROOT' | 'COMPONENT';
    componentType: string;
    rawPurl: string | null;
  }>,
  projectKey: string,
): Promise<SbomComponentMembershipRecord[]> {
  const scope = assertExplicitProjectScope(projectKey);
  if (entries.length === 0) {
    return [];
  }
  if (entries.length > 50) {
    throw new ValidationError('SBOM component membership batch exceeds limit of 50');
  }
  const records: SbomComponentMembershipRecord[] = [];
  const flatParams: unknown[] = [];
  for (const e of entries) {
    const safeSbomId = assertSafeId(e.sbomId, 'sbomId');
    const safeLotId = assertSafeId(e.lotId, 'lotId');
    const safeType = assertNonEmptyText(e.componentType, 'componentType', 32);
    const safeBomRef = e.bomRef !== null ? assertNonEmptyText(e.bomRef, 'bomRef', 255) : null;
    validateNullableMaxLen(e.rawPurl, 'rawPurl', PKG_IDENTITY_BOUNDS.rawPurl);
    const refDisc = safeBomRef ?? `slot:${e.slotIndex}`;
    const membershipKey = createHash('sha256')
      .update(`${scope}:${safeSbomId}:${safeLotId}:${refDisc}`, 'utf8')
      .digest('hex');
    records.push({
      membershipKey,
      projectKey: scope,
      sbomId: safeSbomId,
      lotId: safeLotId,
      bomRef: safeBomRef,
      componentRole: e.componentRole,
      componentType: safeType,
      rawPurl: e.rawPurl,
    });
    flatParams.push(membershipKey, scope, safeSbomId, safeLotId, safeBomRef, e.componentRole, safeType, e.rawPurl);
  }

  const rowPlaceholders = records.map(() => '(?, ?, ?, ?, ?, ?, ?, ?)').join(', ');
  try {
    await withSchemaRetry(() =>
      sql
        .prepare(
          `INSERT INTO rt_sbom_components (membership_key, project_key, sbom_id, lot_id, bom_ref, component_role, component_type, raw_purl)
           VALUES ${rowPlaceholders}`,
        )
        .bindParams(...flatParams)
        .execute(),
    );
    return records;
  } catch (err) {
    if (!isDuplicateKeyError(err)) {
      throw err;
    }
    const out: SbomComponentMembershipRecord[] = [];
    for (const entry of entries) {
      out.push(await upsertSbomComponentMembership(entry, scope));
    }
    return out;
  }
}

/**
 * Batch-inserts missing SBOM dependency edges into rt_lot_edges (never updating or deleting
 * existing legacy/manual edges) and records idempotent source evidence in rt_edge_evidence.
 */
export async function ensureScopedEdgesWithEvidenceBatch(
  edges: ReadonlyArray<LotEdge>,
  sbomId: string,
  projectKey: string,
): Promise<number> {
  const scope = assertExplicitProjectScope(projectKey);
  const safeSbomId = assertSafeId(sbomId, 'sbomId');
  if (edges.length === 0) {
    return 0;
  }
  if (edges.length > 150) {
    throw new ValidationError('SBOM dependency edge batch exceeds limit of 150');
  }

  const chunkSize = 75;
  let recorded = 0;
  const observedAt = new Date().toISOString();

  for (let i = 0; i < edges.length; i += chunkSize) {
    const chunk = edges.slice(i, i + chunkSize).map((edge) => {
      const safeSource = assertSafeId(edge.sourceId, 'sourceId');
      const safeTarget = assertSafeId(edge.targetId, 'targetId');
      const edgeKey = buildCanonicalEdgeKey({ ...edge, sourceId: safeSource, targetId: safeTarget }, scope);
      const evidenceKey = createHash('sha256')
        .update(`${scope}:${safeSbomId}:${edgeKey}`, 'utf8')
        .digest('hex');
      return { edgeKey, evidenceKey, sourceId: safeSource, targetId: safeTarget, relation: edge.relation };
    });

    const edgePlaceholders = chunk.map(() => '?').join(', ');
    const existingEdgesRes = await withSchemaRetry(() =>
      sql
        .prepare<{ edge_key: string; project_key: string }>(
          `SELECT edge_key, project_key FROM rt_lot_edges WHERE edge_key IN (${edgePlaceholders}) LIMIT ${chunk.length}`,
        )
        .bindParams(...chunk.map((c) => c.edgeKey))
        .execute(),
    );
    const existingEdgeSet = new Set<string>();
    for (const r of existingEdgesRes.rows) {
      if (!hasExactProjectScope(r.project_key, scope)) {
        throw new ValidationError(`Cross-project ID conflict on rt_lot_edges (${r.edge_key})`);
      }
      existingEdgeSet.add(r.edge_key);
    }

    const missingEdges = chunk.filter((c) => !existingEdgeSet.has(c.edgeKey));
    if (missingEdges.length > 0) {
      const edgeValues = missingEdges.map(() => '(?, ?, ?, ?, ?)').join(', ');
      const edgeParams = missingEdges.flatMap((c) => [c.edgeKey, c.sourceId, c.targetId, c.relation, scope]);
      try {
        await withSchemaRetry(() =>
          sql
            .prepare(
              `INSERT INTO rt_lot_edges (edge_key, source_id, target_id, relation, project_key) VALUES ${edgeValues}`,
            )
            .bindParams(...edgeParams)
            .execute(),
        );
      } catch (err) {
        if (!isDuplicateKeyError(err)) {
          throw err;
        }
        for (const item of missingEdges) {
          await ensureScopedEdgeWithEvidence(
            { sourceId: item.sourceId, targetId: item.targetId, relation: item.relation },
            safeSbomId,
            scope,
          );
        }
      }
    }

    const existingEvRes = await withSchemaRetry(() =>
      sql
        .prepare<{ evidence_key: string; project_key: string }>(
          `SELECT evidence_key, project_key FROM rt_edge_evidence WHERE evidence_key IN (${edgePlaceholders}) LIMIT ${chunk.length}`,
        )
        .bindParams(...chunk.map((c) => c.evidenceKey))
        .execute(),
    );
    const existingEvSet = new Set<string>();
    for (const r of existingEvRes.rows) {
      if (!hasExactProjectScope(r.project_key, scope)) {
        throw new ValidationError(`Cross-project conflict on rt_edge_evidence (${r.evidence_key})`);
      }
      existingEvSet.add(r.evidence_key);
    }

    const missingEv = chunk.filter((c) => !existingEvSet.has(c.evidenceKey));
    if (missingEv.length > 0) {
      const evValues = missingEv.map(() => '(?, ?, ?, ?, ?, ?, ?, ?)').join(', ');
      const evParams = missingEv.flatMap((c) => [
        c.evidenceKey,
        scope,
        c.edgeKey,
        safeSbomId,
        c.sourceId,
        c.targetId,
        c.relation,
        observedAt,
      ]);
      try {
        await withSchemaRetry(() =>
          sql
            .prepare(
              `INSERT INTO rt_edge_evidence (evidence_key, project_key, edge_key, sbom_id, source_id, target_id, relation, observed_at)
               VALUES ${evValues}`,
            )
            .bindParams(...evParams)
            .execute(),
        );
      } catch (err) {
        if (!isDuplicateKeyError(err)) {
          throw err;
        }
        for (const item of missingEv) {
          await ensureScopedEdgeWithEvidence(
            { sourceId: item.sourceId, targetId: item.targetId, relation: item.relation },
            safeSbomId,
            scope,
          );
        }
      }
    }

    recorded += chunk.length;
  }

  return recorded;
}

interface AdvisoryRow {
  id: string;
  project_key: string;
  advisory_key_sha256: string;
  source_name: string;
  primary_id: string;
  source_url: string | null;
  aliases_json: string | null;
  primary_severity: VulnerabilitySeverity;
  cvss_version: string | null;
  cvss_score: number | string | null;
  cvss_vector: string | null;
  ratings_json: string | null;
  cwes_json: string | null;
  summary: string | null;
  description: string | null;
  references_json: string | null;
  recommendation_text: string | null;
  published_at: string | null;
  updated_at: string | null;
  ingested_updated_at: string;
}

interface PackageFindingRow {
  id: string;
  project_key: string;
  lot_id: string;
  advisory_id: string;
  applicability_status: ApplicabilityStatus;
  match_confidence: MatchConfidence;
  evidence_source: FindingEvidenceSource;
  analysis_state: CycloneDxAnalysisState | null;
  analysis_justification: string | null;
  analysis_detail: string | null;
  affected_range_raw: string | null;
  fixed_version: string | null;
  fix_provenance: FixProvenance;
  recommended_upgrade: string | null;
  source_sbom_id: string | null;
  created_by: string;
  updated_by: string;
  created_at: string;
  updated_at: string;
}

interface FindingObservationRow {
  observation_key: string;
  project_key: string;
  finding_id: string;
  sbom_id: string;
  lot_id: string;
  advisory_id: string;
  applicability_status: ApplicabilityStatus;
  match_confidence: MatchConfidence;
  analysis_state: CycloneDxAnalysisState | null;
  affected_range_raw: string | null;
  fixed_version: string | null;
  fix_provenance: FixProvenance;
  observed_at: string;
}

function assertStrictVulnProjectScope(projectKey: string, opName: string): string {
  if (typeof projectKey !== 'string' || !/^[A-Za-z0-9_-]{1,20}$/.test(projectKey.trim())) {
    throw new ValidationError(`Explicit non-GLOBAL projectKey is required for ${opName}`);
  }
  const scope = normalizeProjectKey(projectKey);
  if (scope === 'GLOBAL') {
    throw new ValidationError(`${opName} cannot target GLOBAL scope`);
  }
  return scope;
}

function rowToAdvisoryRecord(r: AdvisoryRow): AdvisoryRecord {
  const numericCvss = r.cvss_score !== null && r.cvss_score !== undefined ? Number(r.cvss_score) : null;
  return {
    id: r.id,
    projectKey: r.project_key,
    advisoryKeySha256: r.advisory_key_sha256,
    sourceName: r.source_name,
    primaryId: r.primary_id,
    sourceUrl: r.source_url,
    aliasesJson: r.aliases_json,
    primarySeverity: r.primary_severity,
    cvssVersion: r.cvss_version,
    cvssScore: numericCvss !== null && Number.isFinite(numericCvss) ? numericCvss : null,
    cvssVector: r.cvss_vector,
    ratingsJson: r.ratings_json,
    cwesJson: r.cwes_json,
    summary: r.summary,
    description: r.description,
    referencesJson: r.references_json,
    recommendationText: r.recommendation_text,
    publishedAt: r.published_at,
    updatedAt: r.updated_at,
    ingestedUpdatedAt: r.ingested_updated_at,
  };
}

function rowToPackageFindingRecord(r: PackageFindingRow): PackageFindingRecord {
  return {
    id: r.id,
    projectKey: r.project_key,
    lotId: r.lot_id,
    advisoryId: r.advisory_id,
    applicabilityStatus: r.applicability_status,
    matchConfidence: r.match_confidence,
    evidenceSource: r.evidence_source,
    analysisState: r.analysis_state,
    analysisJustification: r.analysis_justification,
    analysisDetail: r.analysis_detail,
    affectedRangeRaw: r.affected_range_raw,
    fixedVersion: r.fixed_version,
    fixProvenance: r.fix_provenance,
    recommendedUpgrade: r.recommended_upgrade,
    sourceSbomId: r.source_sbom_id,
    createdBy: r.created_by,
    updatedBy: r.updated_by,
    createdAt: r.created_at,
    updatedAt: r.updated_at,
  };
}

function rowToFindingObservationRecord(r: FindingObservationRow): FindingObservationRecord {
  return {
    observationKey: r.observation_key,
    projectKey: r.project_key,
    findingId: r.finding_id,
    sbomId: r.sbom_id,
    lotId: r.lot_id,
    advisoryId: r.advisory_id,
    applicabilityStatus: r.applicability_status,
    matchConfidence: r.match_confidence,
    analysisState: r.analysis_state,
    affectedRangeRaw: r.affected_range_raw,
    fixedVersion: r.fixed_version,
    fixProvenance: r.fix_provenance,
    observedAt: r.observed_at,
  };
}

export function buildScopedAdvisoryId(projectKey: string, primaryId: string): string {
  const scope = assertStrictVulnProjectScope(projectKey, 'buildScopedAdvisoryId');
  const safeId = assertNonEmptyText(primaryId, 'primaryId', 128);
  const hash = createHash('sha256').update(`${scope}\u0000${safeId}`).digest('hex').slice(0, 48);
  return `adv-${hash}`;
}

export function buildScopedPackageFindingId(projectKey: string, lotId: string, advisoryId: string): string {
  const scope = assertStrictVulnProjectScope(projectKey, 'buildScopedPackageFindingId');
  const safeLot = assertSafeId(lotId, 'lotId');
  const safeAdv = assertSafeId(advisoryId, 'advisoryId');
  const hash = createHash('sha256')
    .update(`${scope}\u0000${safeLot}\u0000${safeAdv}`)
    .digest('hex')
    .slice(0, 48);
  return `fnd-${hash}`;
}

export function buildScopedFindingObservationKey(projectKey: string, sbomId: string, findingId: string): string {
  const scope = assertStrictVulnProjectScope(projectKey, 'buildScopedFindingObservationKey');
  const safeSbom = assertSafeId(sbomId, 'sbomId');
  const safeFinding = assertSafeId(findingId, 'findingId');
  const hash = createHash('sha256')
    .update(`${scope}\u0000${safeSbom}\u0000${safeFinding}`)
    .digest('hex')
    .slice(0, 48);
  return `fob-${hash}`;
}

function serializeBoundedJson(value: unknown, maxBytes: number): string {
  const raw = JSON.stringify(value);
  return raw.length <= maxBytes ? raw : JSON.stringify([]);
}

export interface UpsertAdvisoryInput {
  advisoryKeySha256: string;
  sourceName: string;
  primaryId: string;
  sourceUrl?: string | null;
  aliases: string[];
  primarySeverity: VulnerabilitySeverity;
  cvssVersion?: string | null;
  cvssScore?: number | null;
  cvssVector?: string | null;
  ratings: AdvisoryRating[];
  cwes: number[];
  summary?: string | null;
  description?: string | null;
  references: AdvisoryReference[];
  recommendationText?: string | null;
  publishedAt?: string | null;
  updatedAt?: string | null;
}

function parseStoredJsonArray<T>(raw: string | null): T[] {
  if (!raw) return [];
  try {
    const parsed = JSON.parse(raw) as unknown;
    return Array.isArray(parsed) ? (parsed as T[]) : [];
  } catch {
    return [];
  }
}

function mergeUniqueStrings(existing: ReadonlyArray<string>, incoming: ReadonlyArray<string>, maxItems = 16): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const item of [...existing, ...incoming]) {
    if (typeof item !== 'string' || !item || seen.has(item)) continue;
    seen.add(item);
    out.push(item);
    if (out.length >= maxItems) break;
  }
  return out;
}

function mergeUniqueNumbers(existing: ReadonlyArray<number>, incoming: ReadonlyArray<number>, maxItems = 16): number[] {
  const seen = new Set<number>();
  const out: number[] = [];
  for (const item of [...existing, ...incoming]) {
    if (typeof item !== 'number' || !Number.isFinite(item) || seen.has(item)) continue;
    seen.add(item);
    out.push(item);
    if (out.length >= maxItems) break;
  }
  return out;
}

function mergeUniqueReferences(
  existing: ReadonlyArray<AdvisoryReference>,
  incoming: ReadonlyArray<AdvisoryReference>,
  maxItems = 16,
): AdvisoryReference[] {
  const seen = new Set<string>();
  const out: AdvisoryReference[] = [];
  for (const item of [...existing, ...incoming]) {
    if (!item || typeof item !== 'object') continue;
    const key = `${item.id ?? ''}\u0000${item.url ?? ''}\u0000${item.sourceName ?? ''}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(item);
    if (out.length >= maxItems) break;
  }
  return out;
}

export async function upsertAdvisory(input: UpsertAdvisoryInput, projectKey: string): Promise<AdvisoryRecord> {
  await ensureVulnerabilitySchemaReady();
  const scope = assertStrictVulnProjectScope(projectKey, 'upsertAdvisory');
  const primaryId = assertNonEmptyText(input.primaryId, 'primaryId', 128);
  const sourceName = assertNonEmptyText(input.sourceName || 'SBOM_ADVISORY', 'sourceName', 128);
  const advisoryKeySha256 = assertSafeId(input.advisoryKeySha256, 'advisoryKeySha256');
  const id = buildScopedAdvisoryId(scope, primaryId);
  const ingestedNow = new Date().toISOString();

  const sourceUrl = input.sourceUrl ? input.sourceUrl.slice(0, 512) : null;
  const aliasesJson = serializeBoundedJson(input.aliases, 1024);
  const cvssVersion = input.cvssVersion ? input.cvssVersion.slice(0, 16) : null;
  const cvssScore =
    typeof input.cvssScore === 'number' && Number.isFinite(input.cvssScore)
      ? Math.round(input.cvssScore * 10) / 10
      : null;
  const cvssVector = input.cvssVector ? input.cvssVector.slice(0, 160) : null;
  const ratingsJson = serializeBoundedJson(input.ratings, 4096);
  const cwesJson = serializeBoundedJson(input.cwes, 512);
  const summary = input.summary ? input.summary.slice(0, 512) : null;
  const description = input.description ? input.description.slice(0, 2000) : null;
  const referencesJson = serializeBoundedJson(input.references, 2048);
  const recommendationText = input.recommendationText ? input.recommendationText.slice(0, 2000) : null;
  const publishedAt = input.publishedAt ? input.publishedAt.slice(0, 40) : null;
  const updatedAt = input.updatedAt ? input.updatedAt.slice(0, 40) : null;

  const existingRes = await withSchemaRetry(() =>
    sql
      .prepare<AdvisoryRow>(
        `SELECT * FROM rt_advisories
         WHERE id = ? OR (project_key = ? AND primary_id = ?) OR (project_key = ? AND advisory_key_sha256 = ?) LIMIT 2`,
      )
      .bindParams(id, scope, primaryId, scope, advisoryKeySha256)
      .execute(),
  );
  const existing = existingRes.rows[0];
  if (existing && !hasExactProjectScope(existing.project_key, scope)) {
    throw new ValidationError(`Cross-project conflict on rt_advisories (${id})`);
  }

  const updateExisting = async (existingRow: AdvisoryRow): Promise<AdvisoryRecord> => {
    const targetId = existingRow.id;
    const mergedAliasesJson = serializeBoundedJson(
      mergeUniqueStrings(parseStoredJsonArray<string>(existingRow.aliases_json), input.aliases, 16),
      1024,
    );
    const mergedCwesJson = serializeBoundedJson(
      mergeUniqueNumbers(parseStoredJsonArray<number>(existingRow.cwes_json), input.cwes, 16),
      512,
    );
    const mergedReferencesJson = serializeBoundedJson(
      mergeUniqueReferences(parseStoredJsonArray<AdvisoryReference>(existingRow.references_json), input.references, 16),
      2048,
    );
    const existingRatings = parseStoredJsonArray<AdvisoryRating>(existingRow.ratings_json);
    const preserveRatings = input.ratings.length === 0 && existingRatings.length > 0;
    const effectiveRatingsJson = preserveRatings
      ? (existingRow.ratings_json ?? '[]')
      : input.ratings.length > 0
        ? ratingsJson
        : (existingRow.ratings_json ?? '[]');
    const effectiveSeverity =
      input.primarySeverity !== 'UNKNOWN'
        ? input.primarySeverity
        : existingRow.primary_severity;

    const upd = await withSchemaRetry(() =>
      sql
        .prepare(
          `UPDATE rt_advisories
           SET source_name = ?, source_url = COALESCE(?, source_url), aliases_json = ?, primary_severity = ?,
               cvss_version = COALESCE(?, cvss_version), cvss_score = COALESCE(?, cvss_score),
               cvss_vector = COALESCE(?, cvss_vector), ratings_json = ?, cwes_json = ?,
               summary = COALESCE(?, summary), description = COALESCE(?, description),
               references_json = ?, recommendation_text = COALESCE(?, recommendation_text),
               published_at = COALESCE(?, published_at), updated_at = COALESCE(?, updated_at),
               ingested_updated_at = ?
           WHERE id = ? AND project_key = ?`,
        )
        .bindParams(
          sourceName,
          sourceUrl,
          mergedAliasesJson,
          effectiveSeverity,
          cvssVersion,
          cvssScore,
          cvssVector,
          effectiveRatingsJson,
          mergedCwesJson,
          summary,
          description,
          mergedReferencesJson,
          recommendationText,
          publishedAt,
          updatedAt,
          ingestedNow,
          targetId,
          scope,
        )
        .execute(),
    );
    if (!didConditionalUpdateMatchRow((upd as { rows?: unknown } | undefined)?.rows)) {
      throw new ValidationError(`Scoped update rejected for advisory ${targetId}`);
    }
    const reread = await withSchemaRetry(() =>
      sql
        .prepare<AdvisoryRow>(`SELECT * FROM rt_advisories WHERE id = ? AND project_key = ? LIMIT 1`)
        .bindParams(targetId, scope)
        .execute(),
    );
    if (!reread.rows[0]) {
      throw new ValidationError(`Advisory ${targetId} missing after update`);
    }
    return rowToAdvisoryRecord(reread.rows[0]);
  };

  if (existing) {
    return updateExisting(existing);
  }

  try {
    await withSchemaRetry(() =>
      sql
        .prepare(
          `INSERT INTO rt_advisories (
             id, project_key, advisory_key_sha256, source_name, primary_id, source_url, aliases_json,
             primary_severity, cvss_version, cvss_score, cvss_vector, ratings_json, cwes_json,
             summary, description, references_json, recommendation_text, published_at, updated_at, ingested_updated_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .bindParams(
          id,
          scope,
          advisoryKeySha256,
          sourceName,
          primaryId,
          sourceUrl,
          aliasesJson,
          input.primarySeverity,
          cvssVersion,
          cvssScore,
          cvssVector,
          ratingsJson,
          cwesJson,
          summary,
          description,
          referencesJson,
          recommendationText,
          publishedAt,
          updatedAt,
          ingestedNow,
        )
        .execute(),
    );
    return {
      id,
      projectKey: scope,
      advisoryKeySha256,
      sourceName,
      primaryId,
      sourceUrl,
      aliasesJson,
      primarySeverity: input.primarySeverity,
      cvssVersion,
      cvssScore,
      cvssVector,
      ratingsJson,
      cwesJson,
      summary,
      description,
      referencesJson,
      recommendationText,
      publishedAt,
      updatedAt,
      ingestedUpdatedAt: ingestedNow,
    };
  } catch (err) {
    if (!isDuplicateKeyError(err)) {
      throw err;
    }
    const raced = await withSchemaRetry(() =>
      sql
        .prepare<AdvisoryRow>(
          `SELECT * FROM rt_advisories
           WHERE id = ? OR (project_key = ? AND primary_id = ?) OR (project_key = ? AND advisory_key_sha256 = ?) LIMIT 2`,
        )
        .bindParams(id, scope, primaryId, scope, advisoryKeySha256)
        .execute(),
    );
    const winner = raced.rows[0];
    if (!winner || !hasExactProjectScope(winner.project_key, scope)) {
      throw new ValidationError(`Cross-project conflict on rt_advisories (${id})`);
    }
    return updateExisting(winner);
  }
}

export interface UpsertPackageFindingInput {
  lotId: string;
  advisoryId: string;
  applicabilityStatus: ApplicabilityStatus;
  matchConfidence: MatchConfidence;
  evidenceSource: FindingEvidenceSource;
  analysisState?: CycloneDxAnalysisState | null;
  analysisJustification?: string | null;
  analysisDetail?: string | null;
  affectedRangeRaw?: string | null;
  fixedVersion?: string | null;
  fixProvenance: FixProvenance;
  recommendedUpgrade?: string | null;
  sourceSbomId?: string | null;
  actorId: string;
}

export async function upsertPackageFinding(
  input: UpsertPackageFindingInput,
  projectKey: string,
): Promise<PackageFindingRecord> {
  await ensureVulnerabilitySchemaReady();
  const scope = assertStrictVulnProjectScope(projectKey, 'upsertPackageFinding');
  const lotId = assertSafeId(input.lotId, 'lotId');
  const advisoryId = assertSafeId(input.advisoryId, 'advisoryId');
  const actorId = assertNonEmptyText(input.actorId, 'actorId', 128);
  const id = buildScopedPackageFindingId(scope, lotId, advisoryId);
  const now = new Date().toISOString();

  const analysisJustification = input.analysisJustification ? input.analysisJustification.slice(0, 64) : null;
  const analysisDetail = input.analysisDetail ? input.analysisDetail.slice(0, 1000) : null;
  const affectedRangeRaw = input.affectedRangeRaw ? input.affectedRangeRaw.slice(0, 2048) : null;
  const fixedVersion = input.fixedVersion ? input.fixedVersion.slice(0, 128) : null;
  const recommendedUpgrade = input.recommendedUpgrade ? input.recommendedUpgrade.slice(0, 512) : null;
  const sourceSbomId = input.sourceSbomId ? assertSafeId(input.sourceSbomId, 'sourceSbomId') : null;

  const existingRes = await withSchemaRetry(() =>
    sql
      .prepare<PackageFindingRow>(
        `SELECT * FROM rt_package_findings WHERE id = ? OR (project_key = ? AND lot_id = ? AND advisory_id = ?) LIMIT 2`,
      )
      .bindParams(id, scope, lotId, advisoryId)
      .execute(),
  );
  const existing = existingRes.rows[0];
  if (existing && !hasExactProjectScope(existing.project_key, scope)) {
    throw new ValidationError(`Cross-project conflict on rt_package_findings (${id})`);
  }

  const preserveOrUpdateExisting = async (row: PackageFindingRow): Promise<PackageFindingRecord> => {
    if (!hasExactProjectScope(row.project_key, scope)) {
      throw new ValidationError(`Cross-project conflict on rt_package_findings (${row.id})`);
    }
    if (row.evidence_source === 'MANUAL_TRIAGE' && input.evidenceSource !== 'MANUAL_TRIAGE') {
      // Preserve authoritative manual triage decisions against automated SBOM overwrites; only record latest source SBOM.
      if (sourceSbomId && row.source_sbom_id !== sourceSbomId) {
        await withSchemaRetry(() =>
          sql
            .prepare(
              `UPDATE rt_package_findings SET source_sbom_id = ?, updated_at = ?
               WHERE id = ? AND project_key = ? AND evidence_source = 'MANUAL_TRIAGE'`,
            )
            .bindParams(sourceSbomId, now, row.id, scope)
            .execute(),
        );
        return { ...rowToPackageFindingRecord(row), sourceSbomId, updatedAt: now };
      }
      return rowToPackageFindingRecord(row);
    }

    const guardClause = input.evidenceSource === 'MANUAL_TRIAGE' ? '' : ` AND evidence_source <> 'MANUAL_TRIAGE'`;
    const upd = await withSchemaRetry(() =>
      sql
        .prepare(
          `UPDATE rt_package_findings
           SET applicability_status = ?, match_confidence = ?, evidence_source = ?, analysis_state = ?,
               analysis_justification = ?, analysis_detail = ?, affected_range_raw = ?, fixed_version = ?,
               fix_provenance = ?, recommended_upgrade = ?, source_sbom_id = COALESCE(?, source_sbom_id),
               updated_by = ?, updated_at = ?
           WHERE id = ? AND project_key = ?${guardClause}`,
        )
        .bindParams(
          input.applicabilityStatus,
          input.matchConfidence,
          input.evidenceSource,
          input.analysisState ?? null,
          analysisJustification,
          analysisDetail,
          affectedRangeRaw,
          fixedVersion,
          input.fixProvenance,
          recommendedUpgrade,
          sourceSbomId,
          actorId,
          now,
          row.id,
          scope,
        )
        .execute(),
    );

    if (!didConditionalUpdateMatchRow((upd as { rows?: unknown } | undefined)?.rows)) {
      const reread = await withSchemaRetry(() =>
        sql.prepare<PackageFindingRow>(`SELECT * FROM rt_package_findings WHERE id = ? LIMIT 1`).bindParams(row.id).execute(),
      );
      const latest = reread.rows[0];
      if (!latest || !hasExactProjectScope(latest.project_key, scope)) {
        throw new ValidationError(`Scoped finding update rejected for ${row.id}`);
      }
      if (latest.evidence_source === 'MANUAL_TRIAGE' && input.evidenceSource !== 'MANUAL_TRIAGE') {
        return rowToPackageFindingRecord(latest);
      }
      throw new ValidationError(`Scoped finding update failed for ${row.id}`);
    }

    return {
      id: row.id,
      projectKey: scope,
      lotId,
      advisoryId,
      applicabilityStatus: input.applicabilityStatus,
      matchConfidence: input.matchConfidence,
      evidenceSource: input.evidenceSource,
      analysisState: input.analysisState ?? null,
      analysisJustification,
      analysisDetail,
      affectedRangeRaw,
      fixedVersion,
      fixProvenance: input.fixProvenance,
      recommendedUpgrade,
      sourceSbomId: sourceSbomId ?? row.source_sbom_id,
      createdBy: row.created_by,
      updatedBy: actorId,
      createdAt: row.created_at,
      updatedAt: now,
    };
  };

  if (existing) {
    return preserveOrUpdateExisting(existing);
  }

  try {
    await withSchemaRetry(() =>
      sql
        .prepare(
          `INSERT INTO rt_package_findings (
             id, project_key, lot_id, advisory_id, applicability_status, match_confidence, evidence_source,
             analysis_state, analysis_justification, analysis_detail, affected_range_raw, fixed_version,
             fix_provenance, recommended_upgrade, source_sbom_id, created_by, updated_by, created_at, updated_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .bindParams(
          id,
          scope,
          lotId,
          advisoryId,
          input.applicabilityStatus,
          input.matchConfidence,
          input.evidenceSource,
          input.analysisState ?? null,
          analysisJustification,
          analysisDetail,
          affectedRangeRaw,
          fixedVersion,
          input.fixProvenance,
          recommendedUpgrade,
          sourceSbomId,
          actorId,
          actorId,
          now,
          now,
        )
        .execute(),
    );
    return {
      id,
      projectKey: scope,
      lotId,
      advisoryId,
      applicabilityStatus: input.applicabilityStatus,
      matchConfidence: input.matchConfidence,
      evidenceSource: input.evidenceSource,
      analysisState: input.analysisState ?? null,
      analysisJustification,
      analysisDetail,
      affectedRangeRaw,
      fixedVersion,
      fixProvenance: input.fixProvenance,
      recommendedUpgrade,
      sourceSbomId,
      createdBy: actorId,
      updatedBy: actorId,
      createdAt: now,
      updatedAt: now,
    };
  } catch (err) {
    if (!isDuplicateKeyError(err)) {
      throw err;
    }
    const raced = await withSchemaRetry(() =>
      sql
        .prepare<PackageFindingRow>(
          `SELECT * FROM rt_package_findings WHERE id = ? OR (project_key = ? AND lot_id = ? AND advisory_id = ?) LIMIT 2`,
        )
        .bindParams(id, scope, lotId, advisoryId)
        .execute(),
    );
    const winner = raced.rows[0];
    if (!winner || !hasExactProjectScope(winner.project_key, scope)) {
      throw new ValidationError(`Cross-project conflict on rt_package_findings (${id})`);
    }
    return preserveOrUpdateExisting(winner);
  }
}

export async function updateManualFindingTriage(
  input: {
    findingId: string;
    applicabilityStatus: ApplicabilityStatus;
    fixedVersion?: string | null;
    fixProvenance?: FixProvenance;
    recommendedUpgrade?: string | null;
    analysisDetail?: string | null;
    actorId: string;
  },
  projectKey: string,
): Promise<PackageFindingRecord> {
  const scope = assertStrictVulnProjectScope(projectKey, 'updateManualFindingTriage');
  const findingId = assertSafeId(input.findingId, 'findingId');
  const actorId = assertNonEmptyText(input.actorId, 'actorId', 128);
  const existingRes = await withSchemaRetry(() =>
    sql
      .prepare<PackageFindingRow>(`SELECT * FROM rt_package_findings WHERE id = ? AND project_key = ? LIMIT 1`)
      .bindParams(findingId, scope)
      .execute(),
  );
  const existing = existingRes.rows[0];
  if (!existing) {
    throw new ValidationError(`Finding ${findingId} was not found in project ${scope}`);
  }
  const fixedVersion =
    input.fixedVersion !== undefined
      ? input.fixedVersion
        ? assertNonEmptyText(input.fixedVersion, 'fixedVersion', 128)
        : null
      : existing.fixed_version;
  const recommendedUpgrade =
    input.recommendedUpgrade !== undefined
      ? input.recommendedUpgrade
        ? input.recommendedUpgrade.slice(0, 512)
        : null
      : existing.recommended_upgrade;
  const analysisDetail =
    input.analysisDetail !== undefined
      ? input.analysisDetail
        ? input.analysisDetail.slice(0, 1000)
        : null
      : existing.analysis_detail;

  if (
    input.applicabilityStatus === 'NOT_AFFECTED' &&
    input.fixedVersion !== undefined &&
    fixedVersion !== null &&
    fixedVersion !== existing.fixed_version
  ) {
    throw new ValidationError('NOT_AFFECTED finding triage cannot assert a new fixedVersion');
  }

  const matchesVerifiedAdvisoryFix =
    existing.fix_provenance === 'VERIFIED_ADVISORY_FIELD' &&
    Boolean(fixedVersion) &&
    fixedVersion === existing.fixed_version;

  let fixProvenance: FixProvenance;
  if (input.fixProvenance !== undefined) {
    if (input.fixProvenance === 'VERIFIED_ADVISORY_FIELD') {
      if (!fixedVersion) {
        throw new ValidationError('VERIFIED_ADVISORY_FIELD requires a non-empty fixedVersion');
      }
      if (!matchesVerifiedAdvisoryFix) {
        throw new ValidationError(
          'Manual triage cannot assert VERIFIED_ADVISORY_FIELD without advisory verification; use UNVERIFIED_RECOMMENDATION',
        );
      }
      fixProvenance = 'VERIFIED_ADVISORY_FIELD';
    } else if (input.fixProvenance === 'NONE') {
      if (fixedVersion !== null) {
        throw new ValidationError('fixProvenance NONE is inconsistent with a non-empty fixedVersion');
      }
      fixProvenance = 'NONE';
    } else {
      if (!fixedVersion && !recommendedUpgrade) {
        throw new ValidationError('UNVERIFIED_RECOMMENDATION requires fixedVersion or recommendedUpgrade guidance');
      }
      fixProvenance = 'UNVERIFIED_RECOMMENDATION';
    }
  } else if (!fixedVersion) {
    fixProvenance = recommendedUpgrade ? 'UNVERIFIED_RECOMMENDATION' : 'NONE';
  } else {
    fixProvenance = matchesVerifiedAdvisoryFix ? 'VERIFIED_ADVISORY_FIELD' : 'UNVERIFIED_RECOMMENDATION';
  }
  const now = new Date().toISOString();

  const upd = await withSchemaRetry(() =>
    sql
      .prepare(
        `UPDATE rt_package_findings
         SET applicability_status = ?, evidence_source = 'MANUAL_TRIAGE',
             fixed_version = ?, fix_provenance = ?, recommended_upgrade = ?, analysis_detail = ?,
             updated_by = ?, updated_at = ?
         WHERE id = ? AND project_key = ?`,
      )
      .bindParams(
        input.applicabilityStatus,
        fixedVersion,
        fixProvenance,
        recommendedUpgrade,
        analysisDetail,
        actorId,
        now,
        findingId,
        scope,
      )
      .execute(),
  );
  if (!didConditionalUpdateMatchRow((upd as { rows?: unknown } | undefined)?.rows)) {
    throw new ValidationError(`Finding ${findingId} update rejected in project ${scope}`);
  }
  return {
    ...rowToPackageFindingRecord(existing),
    applicabilityStatus: input.applicabilityStatus,
    evidenceSource: 'MANUAL_TRIAGE',
    fixedVersion,
    fixProvenance,
    recommendedUpgrade,
    analysisDetail,
    updatedBy: actorId,
    updatedAt: now,
  };
}

export async function upsertFindingObservationsBatch(
  entries: ReadonlyArray<{
    findingId: string;
    sbomId: string;
    lotId: string;
    advisoryId: string;
    applicabilityStatus: ApplicabilityStatus;
    matchConfidence: MatchConfidence;
    analysisState?: CycloneDxAnalysisState | null;
    affectedRangeRaw?: string | null;
    fixedVersion?: string | null;
    fixProvenance: FixProvenance;
  }>,
  projectKey: string,
): Promise<number> {
  await ensureVulnerabilitySchemaReady();
  const scope = assertStrictVulnProjectScope(projectKey, 'upsertFindingObservationsBatch');
  if (entries.length === 0) return 0;

  const deduped = new Map<
    string,
    {
      observationKey: string;
      findingId: string;
      sbomId: string;
      lotId: string;
      advisoryId: string;
      applicabilityStatus: ApplicabilityStatus;
      matchConfidence: MatchConfidence;
      analysisState: CycloneDxAnalysisState | null;
      affectedRangeRaw: string | null;
      fixedVersion: string | null;
      fixProvenance: FixProvenance;
    }
  >();

  for (const e of entries) {
    const sbomId = assertSafeId(e.sbomId, 'sbomId');
    const findingId = assertSafeId(e.findingId, 'findingId');
    const lotId = assertSafeId(e.lotId, 'lotId');
    const advisoryId = assertSafeId(e.advisoryId, 'advisoryId');
    const observationKey = buildScopedFindingObservationKey(scope, sbomId, findingId);
    deduped.set(observationKey, {
      observationKey,
      findingId,
      sbomId,
      lotId,
      advisoryId,
      applicabilityStatus: e.applicabilityStatus,
      matchConfidence: e.matchConfidence,
      analysisState: e.analysisState ?? null,
      affectedRangeRaw: e.affectedRangeRaw ? e.affectedRangeRaw.slice(0, 2048) : null,
      fixedVersion: e.fixedVersion ? e.fixedVersion.slice(0, 128) : null,
      fixProvenance: e.fixProvenance,
    });
  }

  const allEntries = Array.from(deduped.values());
  const observedAt = new Date().toISOString();
  let written = 0;

  for (let i = 0; i < allEntries.length; i += 25) {
    const chunk = allEntries.slice(i, i + 25);
    const placeholders = chunk.map(() => '?').join(', ');
    const existingRes = await withSchemaRetry(() =>
      sql
        .prepare<{ observation_key: string; project_key: string }>(
          `SELECT observation_key, project_key FROM rt_finding_observations
           WHERE observation_key IN (${placeholders}) LIMIT ${chunk.length}`,
        )
        .bindParams(...chunk.map((c) => c.observationKey))
        .execute(),
    );
    const existingKeys = new Set<string>();
    for (const row of existingRes.rows) {
      if (!hasExactProjectScope(row.project_key, scope)) {
        throw new ValidationError(`Cross-project conflict on rt_finding_observations (${row.observation_key})`);
      }
      existingKeys.add(row.observation_key);
    }

    const missing = chunk.filter((c) => !existingKeys.has(c.observationKey));
    if (missing.length > 0) {
      const valuesSql = missing.map(() => '(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)').join(', ');
      const bindParams = missing.flatMap((c) => [
        c.observationKey,
        scope,
        c.findingId,
        c.sbomId,
        c.lotId,
        c.advisoryId,
        c.applicabilityStatus,
        c.matchConfidence,
        c.analysisState,
        c.affectedRangeRaw,
        c.fixedVersion,
        c.fixProvenance,
        observedAt,
      ]);
      try {
        await withSchemaRetry(() =>
          sql
            .prepare(
              `INSERT INTO rt_finding_observations (
                 observation_key, project_key, finding_id, sbom_id, lot_id, advisory_id,
                 applicability_status, match_confidence, analysis_state, affected_range_raw,
                 fixed_version, fix_provenance, observed_at
               ) VALUES ${valuesSql}`,
            )
            .bindParams(...bindParams)
            .execute(),
        );
      } catch (err) {
        if (!isDuplicateKeyError(err)) {
          throw err;
        }
        for (const item of missing) {
          const check = await withSchemaRetry(() =>
            sql
              .prepare<{ observation_key: string; project_key: string }>(
                `SELECT observation_key, project_key FROM rt_finding_observations WHERE observation_key = ? LIMIT 1`,
              )
              .bindParams(item.observationKey)
              .execute(),
          );
          const owner = check.rows[0];
          if (!owner || !hasExactProjectScope(owner.project_key, scope)) {
            throw new ValidationError(`Cross-project conflict on rt_finding_observations (${item.observationKey})`);
          }
          await withSchemaRetry(() =>
            sql
              .prepare(
                `UPDATE rt_finding_observations
                 SET applicability_status = ?, match_confidence = ?, analysis_state = ?,
                     affected_range_raw = ?, fixed_version = ?, fix_provenance = ?, observed_at = ?
                 WHERE observation_key = ? AND project_key = ?`,
              )
              .bindParams(
                item.applicabilityStatus,
                item.matchConfidence,
                item.analysisState,
                item.affectedRangeRaw,
                item.fixedVersion,
                item.fixProvenance,
                observedAt,
                item.observationKey,
                scope,
              )
              .execute(),
          );
        }
      }
    }
    written += chunk.length;
  }

  return written;
}

export async function listProjectAdvisories(projectKey: string, limit = 100): Promise<AdvisoryRecord[]> {
  const scope = assertStrictVulnProjectScope(projectKey, 'listProjectAdvisories');
  const boundedLimit = clampPositiveInt(limit, 1, 200);
  const res = await withSchemaRetry(() =>
    sql
      .prepare<AdvisoryRow>(
        `SELECT * FROM rt_advisories WHERE project_key = ? ORDER BY ingested_updated_at DESC, id ASC LIMIT ${boundedLimit}`,
      )
      .bindParams(scope)
      .execute(),
  );
  return res.rows.map(rowToAdvisoryRecord);
}

export async function listProjectPackageFindings(projectKey: string, limit = 200): Promise<PackageFindingRecord[]> {
  const scope = assertStrictVulnProjectScope(projectKey, 'listProjectPackageFindings');
  const boundedLimit = clampPositiveInt(limit, 1, 300);
  const res = await withSchemaRetry(() =>
    sql
      .prepare<PackageFindingRow>(
        `SELECT * FROM rt_package_findings WHERE project_key = ? ORDER BY updated_at DESC, id ASC LIMIT ${boundedLimit}`,
      )
      .bindParams(scope)
      .execute(),
  );
  return res.rows.map(rowToPackageFindingRecord);
}

export async function listProjectFindingObservations(
  projectKey: string,
  limit = 300,
): Promise<FindingObservationRecord[]> {
  const scope = assertStrictVulnProjectScope(projectKey, 'listProjectFindingObservations');
  const boundedLimit = clampPositiveInt(limit, 1, 500);
  const res = await withSchemaRetry(() =>
    sql
      .prepare<FindingObservationRow>(
        `SELECT * FROM rt_finding_observations WHERE project_key = ? ORDER BY observed_at DESC, observation_key ASC LIMIT ${boundedLimit}`,
      )
      .bindParams(scope)
      .execute(),
  );
  return res.rows.map(rowToFindingObservationRecord);
}

export interface ProjectLotFindingsQueryResult {
  findings: PackageFindingRecord[];
  advisoriesById: Map<string, AdvisoryRecord>;
  truncated: boolean;
  truncationReason?: string;
}

export async function listProjectFindingsForLots(
  lotIds: ReadonlyArray<string>,
  projectKey: string,
): Promise<ProjectLotFindingsQueryResult> {
  const scope = assertStrictVulnProjectScope(projectKey, 'listProjectFindingsForLots');
  const allUniqueLotIds = Array.from(new Set(lotIds.map((id) => assertSafeId(id, 'lotId'))));
  const truncationReasons: string[] = [];
  if (allUniqueLotIds.length > 250) {
    truncationReasons.push('lot finding lookup exceeded 250 lot limit');
  }
  const uniqueLotIds = allUniqueLotIds.slice(0, 250);
  if (uniqueLotIds.length === 0) {
    return { findings: [], advisoriesById: new Map(), truncated: false };
  }

  const findings: PackageFindingRecord[] = [];
  const advisoryIds = new Set<string>();
  for (let i = 0; i < uniqueLotIds.length; i += 50) {
    const chunk = uniqueLotIds.slice(i, i + 50);
    const placeholders = chunk.map(() => '?').join(', ');
    const res = await withSchemaRetry(() =>
      sql
        .prepare<PackageFindingRow>(
          `SELECT * FROM rt_package_findings WHERE project_key = ? AND lot_id IN (${placeholders}) ORDER BY updated_at DESC, id ASC LIMIT 301`,
        )
        .bindParams(scope, ...chunk)
        .execute(),
    );
    const chunkRows = res.rows.length > 300 ? res.rows.slice(0, 300) : res.rows;
    if (res.rows.length > 300 && !truncationReasons.includes('package findings batch exceeded 300 row limit')) {
      truncationReasons.push('package findings batch exceeded 300 row limit');
    }
    for (const row of chunkRows) {
      const rec = rowToPackageFindingRecord(row);
      findings.push(rec);
      advisoryIds.add(rec.advisoryId);
    }
  }

  const advisoriesById = new Map<string, AdvisoryRecord>();
  const allUniqueAdvIds = Array.from(advisoryIds);
  if (allUniqueAdvIds.length > 250) {
    truncationReasons.push('advisory metadata lookup exceeded 250 item limit');
  }
  const uniqueAdvIds = allUniqueAdvIds.slice(0, 250);
  for (let i = 0; i < uniqueAdvIds.length; i += 50) {
    const chunk = uniqueAdvIds.slice(i, i + 50);
    const placeholders = chunk.map(() => '?').join(', ');
    const res = await withSchemaRetry(() =>
      sql
        .prepare<AdvisoryRow>(
          `SELECT * FROM rt_advisories WHERE project_key = ? AND id IN (${placeholders}) LIMIT 100`,
        )
        .bindParams(scope, ...chunk)
        .execute(),
    );
    for (const row of res.rows) {
      const adv = rowToAdvisoryRecord(row);
      advisoriesById.set(adv.id, adv);
    }
  }

  const truncated = truncationReasons.length > 0;
  return {
    findings,
    advisoriesById,
    truncated,
    ...(truncated ? { truncationReason: truncationReasons.join('; ') } : {}),
  };
}
