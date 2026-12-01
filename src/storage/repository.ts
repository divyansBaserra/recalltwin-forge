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
import { assertLotStatus, assertNonEmptyText, assertSafeId } from '../domain/validation';
import { ensureSchema } from './schema';

interface SupplierRow {
  id: string;
  name: string;
  tier: 'TIER_1' | 'TIER_2';
  region: string;
  risk_rating: number;
  backup_supplier_id: string | null;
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
  if (debug?.code === 'ER_NO_SUCH_TABLE' || debug?.errno === 1146) {
    return true;
  }
  const combined = `${e.message ?? ''} ${debug?.message ?? ''}`;
  return combined.includes("doesn't exist") || combined.includes('ER_NO_SUCH_TABLE');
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

export async function loadGraphDataset(rootId: string): Promise<BlastRadiusInput> {
  const safeRoot = assertSafeId(rootId, 'rootId');

  const [supRes, lotRes, asmRes, edgeRes, artRes] = await withSchemaRetry(() =>
    Promise.all([
      sql.prepare<SupplierRow>(`SELECT id, name, tier, region, risk_rating, backup_supplier_id FROM rt_suppliers LIMIT 200`).execute(),
      sql.prepare<LotRow>(`SELECT id, lot_code, part_number, part_name, supplier_id, firmware_version, status, unit_count, unit_cost_usd FROM rt_component_lots LIMIT 200`).execute(),
      sql.prepare<AssemblyRow>(`SELECT id, name, product_line, regulated_standard, sla_penalty_per_day_usd FROM rt_assemblies LIMIT 200`).execute(),
      sql.prepare<EdgeRow>(`SELECT source_id, target_id, relation FROM rt_lot_edges LIMIT 600`).execute(),
      sql.prepare<ArtifactRow>(`SELECT id, kind, external_key, title, owner_account_id, owner_name, status, url FROM rt_linked_artifacts LIMIT 200`).execute(),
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
    unitCostUsd: r.unit_cost_usd,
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

export async function resolveNodeIdByQuery(queryText: string): Promise<string | null> {
  const safe = assertNonEmptyText(queryText, 'targetId', 64);

  const lotById = await withSchemaRetry(() =>
    sql
      .prepare<{ id: string }>(`SELECT id FROM rt_component_lots WHERE id = ? OR lot_code = ? LIMIT 1`)
      .bindParams(safe, safe)
      .execute(),
  );
  if (lotById.rows[0]?.id) {
    return lotById.rows[0].id;
  }

  const artByKey = await sql
    .prepare<{ id: string }>(`SELECT id FROM rt_linked_artifacts WHERE id = ? OR external_key = ? LIMIT 1`)
    .bindParams(safe, safe)
    .execute();
  return artByKey.rows[0]?.id ?? null;
}

export async function updateLotStatus(
  lotId: string,
  status: LotStatus,
  actorAccountId: string,
  reason: string,
): Promise<ComponentLot | null> {
  const safeId = assertSafeId(lotId, 'lotId');
  const safeStatus = assertLotStatus(status);
  const safeActor = assertNonEmptyText(actorAccountId, 'actorAccountId', 128);
  const safeReason = assertNonEmptyText(reason, 'reason', 400);

  await withSchemaRetry(() =>
    sql
      .prepare(`UPDATE rt_component_lots SET status = ? WHERE id = ?`)
      .bindParams(safeStatus, safeId)
      .execute(),
  );

  await recordAuditEvent(safeId, safeActor, `STATUS_${safeStatus}`, safeReason);

  const updated = await sql
    .prepare<LotRow>(`SELECT id, lot_code, part_number, part_name, supplier_id, firmware_version, status, unit_count, unit_cost_usd FROM rt_component_lots WHERE id = ? LIMIT 1`)
    .bindParams(safeId)
    .execute();
  const row = updated.rows[0];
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
    unitCount: row.unit_count,
    unitCostUsd: row.unit_cost_usd,
  };
}

export async function recordAuditEvent(
  lotId: string,
  actorAccountId: string,
  actionType: string,
  detail: string,
): Promise<void> {
  const id = `evt-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 7)}`;
  const now = new Date().toISOString();
  await withSchemaRetry(() =>
    sql
      .prepare(
        `INSERT INTO rt_audit_events (id, lot_id, actor_account_id, action_type, detail, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
      )
      .bindParams(
        id,
        assertSafeId(lotId, 'lotId'),
        assertNonEmptyText(actorAccountId, 'actorAccountId', 128),
        assertNonEmptyText(actionType, 'actionType', 48),
        assertNonEmptyText(detail, 'detail', 512),
        now,
      )
      .execute(),
  );
}

export async function listRecentAuditEvents(limitCount: number = 25): Promise<AuditEventRow[]> {
  const bounded = Math.max(1, Math.min(limitCount, 50));
  const res = await withSchemaRetry(() =>
    sql
      .prepare<AuditEventRow>(
        `SELECT id, lot_id, actor_account_id, action_type, detail, created_at FROM rt_audit_events ORDER BY created_at DESC LIMIT 50`,
      )
      .execute(),
  );
  return res.rows.slice(0, bounded);
}

export async function upsertSupplier(s: Supplier): Promise<void> {
  await sql
    .prepare(
      `INSERT INTO rt_suppliers (id, name, tier, region, risk_rating, backup_supplier_id)
       VALUES (?, ?, ?, ?, ?, ?)
       ON DUPLICATE KEY UPDATE name = VALUES(name), tier = VALUES(tier), region = VALUES(region), risk_rating = VALUES(risk_rating), backup_supplier_id = VALUES(backup_supplier_id)`,
    )
    .bindParams(s.id, s.name, s.tier, s.region, s.riskRating, s.backupSupplierId ?? null)
    .execute();
}

export async function upsertLot(l: ComponentLot): Promise<void> {
  await sql
    .prepare(
      `INSERT INTO rt_component_lots (id, lot_code, part_number, part_name, supplier_id, firmware_version, status, unit_count, unit_cost_usd)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON DUPLICATE KEY UPDATE lot_code = VALUES(lot_code), part_number = VALUES(part_number), part_name = VALUES(part_name), supplier_id = VALUES(supplier_id), firmware_version = VALUES(firmware_version), status = VALUES(status), unit_count = VALUES(unit_count), unit_cost_usd = VALUES(unit_cost_usd)`,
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
    )
    .execute();
}

export async function upsertAssembly(a: Assembly): Promise<void> {
  await sql
    .prepare(
      `INSERT INTO rt_assemblies (id, name, product_line, regulated_standard, sla_penalty_per_day_usd)
       VALUES (?, ?, ?, ?, ?)
       ON DUPLICATE KEY UPDATE name = VALUES(name), product_line = VALUES(product_line), regulated_standard = VALUES(regulated_standard), sla_penalty_per_day_usd = VALUES(sla_penalty_per_day_usd)`,
    )
    .bindParams(a.id, a.name, a.productLine, a.regulatedStandard, a.slaPenaltyPerDayUsd)
    .execute();
}

export async function upsertArtifact(a: LinkedArtifact): Promise<void> {
  await sql
    .prepare(
      `INSERT INTO rt_linked_artifacts (id, kind, external_key, title, owner_account_id, owner_name, status, url)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)
       ON DUPLICATE KEY UPDATE kind = VALUES(kind), external_key = VALUES(external_key), title = VALUES(title), owner_account_id = VALUES(owner_account_id), owner_name = VALUES(owner_name), status = VALUES(status), url = VALUES(url)`,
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
    )
    .execute();
}

export async function upsertEdge(e: LotEdge): Promise<void> {
  const edgeKey = `${e.sourceId}:${e.relation}:${e.targetId}`.slice(0, 160);
  await sql
    .prepare(
      `INSERT INTO rt_lot_edges (edge_key, source_id, target_id, relation)
       VALUES (?, ?, ?, ?)
       ON DUPLICATE KEY UPDATE relation = VALUES(relation)`,
    )
    .bindParams(edgeKey, e.sourceId, e.targetId, e.relation)
    .execute();
}
