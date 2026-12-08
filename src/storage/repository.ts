import { createHash, randomUUID } from 'node:crypto';
import { sql } from '@forge/sql';
import {
  Assembly,
  BlastRadiusInput,
  ComponentLot,
  LinkedArtifact,
  LotEdge,
  LotStatus,
  Supplier,
} from '../domain/types';
import {
  assertLotStatus,
  assertNonEmptyText,
  assertSafeId,
  normalizeProjectKey,
} from '../domain/validation';
import { ensureSchema } from './schema';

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

async function resolveActiveScope(projectKey?: string): Promise<string> {
  const scope = normalizeProjectKey(projectKey);
  if (scope === 'GLOBAL') {
    return 'GLOBAL';
  }
  const probe = await withSchemaRetry(() =>
    sql
      .prepare<{ cnt: number }>(`SELECT COUNT(*) AS cnt FROM rt_component_lots WHERE project_key = ?`)
      .bindParams(scope)
      .execute(),
  );
  const count = Number(probe.rows[0]?.cnt ?? 0);
  return count > 0 ? scope : 'GLOBAL';
}

export async function loadGraphDataset(rootId: string, projectKey?: string): Promise<BlastRadiusInput> {
  const safeRoot = assertSafeId(rootId, 'rootId');
  const scope = await resolveActiveScope(projectKey);

  const [supRes, lotRes, asmRes, edgeRes, artRes] = await withSchemaRetry(() =>
    Promise.all([
      sql
        .prepare<SupplierRow>(
          `SELECT id, name, tier, region, risk_rating, backup_supplier_id, max_weekly_capacity_units FROM rt_suppliers WHERE project_key IN (?, 'GLOBAL') ORDER BY id ASC LIMIT 500`,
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

export async function resolveNodeIdByQuery(queryText: string, projectKey?: string): Promise<string | null> {
  const safe = assertNonEmptyText(queryText, 'targetId', 64);
  const scope = await resolveActiveScope(projectKey);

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

  const existingRes = await withSchemaRetry(() =>
    sql
      .prepare<LotRow & { project_key?: string }>(
        `SELECT id, lot_code, part_number, part_name, supplier_id, firmware_version, status, unit_count, unit_cost_usd, project_key FROM rt_component_lots WHERE id = ? LIMIT 1`,
      )
      .bindParams(safeId)
      .execute(),
  );
  const existingRow = existingRes.rows[0];
  if (!existingRow) {
    return null;
  }

  const resolvedScope = normalizeProjectKey(existingRow.project_key ?? projectKey);
  await withSchemaRetry(() =>
    sql
      .prepare(`UPDATE rt_component_lots SET status = ? WHERE id = ?`)
      .bindParams(safeStatus, safeId)
      .execute(),
  );

  await recordAuditEvent(safeId, safeActor, `STATUS_${safeStatus}`, safeReason, resolvedScope);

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
  const scope = await resolveActiveScope(projectKey);
  const [rowsRes, countRes] = await withSchemaRetry(() =>
    Promise.all([
      sql
        .prepare<AuditEventRow>(
          `SELECT id, lot_id, actor_account_id, action_type, detail, created_at FROM rt_audit_events WHERE project_key IN (?, 'GLOBAL') ORDER BY created_at DESC LIMIT ${boundedLimit} OFFSET ${boundedOffset}`,
        )
        .bindParams(scope)
        .execute(),
      sql
        .prepare<{ cnt: number }>(
          `SELECT COUNT(*) AS cnt FROM rt_audit_events WHERE project_key IN (?, 'GLOBAL')`,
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

export async function upsertSupplier(s: Supplier, projectKey?: string): Promise<void> {
  const scope = normalizeProjectKey(projectKey);
  await withSchemaRetry(() =>
    sql
      .prepare(
        `INSERT INTO rt_suppliers (id, name, tier, region, risk_rating, backup_supplier_id, max_weekly_capacity_units, project_key)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)
         ON DUPLICATE KEY UPDATE name = VALUES(name), tier = VALUES(tier), region = VALUES(region), risk_rating = VALUES(risk_rating), backup_supplier_id = VALUES(backup_supplier_id), max_weekly_capacity_units = VALUES(max_weekly_capacity_units), project_key = VALUES(project_key)`,
      )
      .bindParams(
        s.id,
        s.name,
        s.tier,
        s.region,
        s.riskRating,
        s.backupSupplierId ?? null,
        s.maxWeeklyCapacityUnits ?? null,
        scope,
      )
      .execute(),
  );
}

export async function upsertLot(l: ComponentLot, projectKey?: string): Promise<void> {
  const scope = normalizeProjectKey(projectKey);
  await withSchemaRetry(() =>
    sql
      .prepare(
        `INSERT INTO rt_component_lots (id, lot_code, part_number, part_name, supplier_id, firmware_version, status, unit_count, unit_cost_usd, project_key)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON DUPLICATE KEY UPDATE lot_code = VALUES(lot_code), part_number = VALUES(part_number), part_name = VALUES(part_name), supplier_id = VALUES(supplier_id), firmware_version = VALUES(firmware_version), status = VALUES(status), unit_count = VALUES(unit_count), unit_cost_usd = VALUES(unit_cost_usd), project_key = VALUES(project_key)`,
      )
      .bindParams(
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
      )
      .execute(),
  );
}

export async function upsertAssembly(a: Assembly, projectKey?: string): Promise<void> {
  const scope = normalizeProjectKey(projectKey);
  await withSchemaRetry(() =>
    sql
      .prepare(
        `INSERT INTO rt_assemblies (id, name, product_line, regulated_standard, sla_penalty_per_day_usd, project_key)
         VALUES (?, ?, ?, ?, ?, ?)
         ON DUPLICATE KEY UPDATE name = VALUES(name), product_line = VALUES(product_line), regulated_standard = VALUES(regulated_standard), sla_penalty_per_day_usd = VALUES(sla_penalty_per_day_usd), project_key = VALUES(project_key)`,
      )
      .bindParams(a.id, a.name, a.productLine, a.regulatedStandard, a.slaPenaltyPerDayUsd, scope)
      .execute(),
  );
}

export async function upsertArtifact(a: LinkedArtifact, projectKey?: string): Promise<void> {
  const scope = normalizeProjectKey(projectKey);
  await withSchemaRetry(() =>
    sql
      .prepare(
        `INSERT INTO rt_linked_artifacts (id, kind, external_key, title, owner_account_id, owner_name, status, url, project_key)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON DUPLICATE KEY UPDATE kind = VALUES(kind), external_key = VALUES(external_key), title = VALUES(title), owner_account_id = VALUES(owner_account_id), owner_name = VALUES(owner_name), status = VALUES(status), url = VALUES(url), project_key = VALUES(project_key)`,
      )
      .bindParams(
        a.id,
        a.kind,
        a.externalKey,
        a.title,
        a.ownerAccountId ?? null,
        a.ownerName ?? null,
        a.status ?? null,
        a.url ?? null,
        scope,
      )
      .execute(),
  );
}

export async function upsertEdge(e: LotEdge, projectKey?: string): Promise<void> {
  const scope = normalizeProjectKey(projectKey);
  const rawKey = `${scope}:${e.sourceId}:${e.relation}:${e.targetId}`;
  const edgeKey =
    rawKey.length <= 160
      ? rawKey
      : `${rawKey.slice(0, 140)}-${createHash('sha256').update(rawKey).digest('hex').slice(0, 16)}`;
  await withSchemaRetry(() =>
    sql
      .prepare(
        `INSERT INTO rt_lot_edges (edge_key, source_id, target_id, relation, project_key)
         VALUES (?, ?, ?, ?, ?)
         ON DUPLICATE KEY UPDATE relation = VALUES(relation), project_key = VALUES(project_key)`,
      )
      .bindParams(edgeKey, e.sourceId, e.targetId, e.relation, scope)
      .execute(),
  );
}

export async function clearWorkspaceRecords(projectKey?: string): Promise<void> {
  const scope = normalizeProjectKey(projectKey);
  const tables = [
    'rt_audit_events',
    'rt_linked_artifacts',
    'rt_lot_edges',
    'rt_assemblies',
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
