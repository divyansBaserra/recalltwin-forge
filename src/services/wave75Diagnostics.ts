import { randomUUID } from 'node:crypto';
import { getAppContext } from '@forge/api';
import { Filter, FilterConditions, kvs } from '@forge/kvs';
import { sql } from '@forge/sql';
import { ValidationError } from '../domain/validation';

const MIGRATION_LEASE_ENTITY = 'migration-lease';
const DEV_ENVIRONMENT_ID = '6c307a1c-bd82-4935-bafb-ddb6b19a0c93';
const DIAG_CONFIRM_TOKEN = 'WAVE_75_READONLY_DIAG';
const TTL_POLL_DELAYS_MS = [2500, 3000] as const;
const CLEANUP_TIMEOUT_RESERVE_MS = 5000;

const EXPECTED_MIGRATION_STEPS = [
  'v001_suppliers_and_lots',
  'v002_component_lots',
  'v003_assemblies_and_edges',
  'v004_edges_artifacts_audit',
  'v005_linked_artifacts',
  'v006_audit_events',
  'v007_supplier_capacity',
  'v008_lot_cost_double',
  'v009_project_scope_lots',
  'v010_project_scope_assemblies',
  'v011_project_scope_edges',
  'v012_project_scope_artifacts',
  'v013_project_scope_audit',
  'v014_project_scope_suppliers',
  'v015_package_identities',
  'v016_sbom_documents',
  'v017_sbom_components',
  'v018_edge_evidence',
  'v019_sbom_serial_unique',
  'v019b_sbom_serial_column',
  'v019c_sbom_serial_drop_legacy_idx',
  'v020_advisories',
  'v021_package_findings',
  'v022_finding_observations',
] as const;

interface DiagLeaseRecord {
  owner: string;
  acquiredAt: string;
  expiresAtIso: string;
}

export interface SafeErrorSummary {
  name: string;
  code?: string;
  httpStatus?: number;
  message: string;
}

export interface KvsStepOutcome {
  passed: boolean;
  error?: SafeErrorSummary;
  observedOwnerMatch?: 'OWNER_A' | 'OWNER_B' | 'ABSENT' | 'OTHER';
}

export interface Wave75DiagnosticReport {
  environmentVerified: 'DEVELOPMENT';
  runId: string;
  executedAt: string;
  kvsDiagnostics: {
    entityName: typeof MIGRATION_LEASE_ENTITY;
    isolatedKeyPrefix: 'schema:migration:diag:wave75:';
    globalLeaseTouched: false;
    createFailIfExists: KvsStepOutcome;
    duplicateRejected: KvsStepOutcome;
    ownerRenew: KvsStepOutcome;
    staleRenewRejected: KvsStepOutcome;
    staleDeleteRejected: KvsStepOutcome;
    ownerDelete: KvsStepOutcome;
    ttlExpiryReacquire: {
      status: 'REACQUIRED_AFTER_TTL' | 'TTL_SWEEP_PENDING_AFTER_WAIT' | 'SKIPPED_TIMEOUT_MARGIN' | 'ERROR';
      elapsedMs: number;
      error?: SafeErrorSummary;
    };
    cleanupAttempted: boolean;
  };
  sqlReadOnlyDiagnostics: {
    ddlExecuted: false;
    ensureSchemaCalled: false;
    tables: string[];
    migrationsTableExists: boolean;
    checkpoints: Array<{ name: string; rowCount: number; firstMigratedAt: string | null }>;
    duplicateCheckpoints: string[];
    pendingMigrations: string[];
    sbomSerialColumnType: string | null;
    sbomIndexes: Array<{ keyName: string; nonUnique: number; columnName: string; seqInIndex: number }>;
    lotUnitCostColumnType: string | null;
  };
}

function summarizeErrorSafe(err: unknown): SafeErrorSummary {
  if (!err || typeof err !== 'object') {
    return { name: 'UnknownError', message: String(err).slice(0, 160) };
  }
  const e = err as {
    name?: unknown;
    code?: unknown;
    message?: unknown;
    responseDetails?: { status?: unknown };
  };
  return {
    name: typeof e.name === 'string' ? e.name.slice(0, 64) : 'Error',
    ...(typeof e.code === 'string' ? { code: e.code.slice(0, 64) } : {}),
    ...(typeof e.responseDetails?.status === 'number' ? { httpStatus: e.responseDetails.status } : {}),
    message: typeof e.message === 'string' ? e.message.slice(0, 160) : 'Operation failed',
  };
}

function classifyOwner(
  record: DiagLeaseRecord | undefined,
  ownerA: string,
  ownerB: string,
): 'OWNER_A' | 'OWNER_B' | 'ABSENT' | 'OTHER' {
  if (!record) return 'ABSENT';
  if (record.owner === ownerA) return 'OWNER_A';
  if (record.owner === ownerB) return 'OWNER_B';
  return 'OTHER';
}

export function assertDevelopmentDiagnosticRuntime(): { remainingMs: number } {
  let ctx: ReturnType<typeof getAppContext>;
  try {
    ctx = getAppContext();
  } catch {
    throw new ValidationError('Wave 7.5 diagnostics require an active Forge development runtime context');
  }
  const envType = typeof ctx.environmentType === 'string' ? ctx.environmentType.trim().toUpperCase() : '';
  const envId = typeof ctx.environmentAri?.environmentId === 'string' ? ctx.environmentAri.environmentId.trim() : '';
  if (envType !== 'DEVELOPMENT' || envId !== DEV_ENVIRONMENT_ID) {
    throw new ValidationError('Wave 7.5 diagnostics are strictly restricted to the RecallTwin development environment');
  }
  let remainingMs = 25_000;
  try {
    const ms = ctx.invocationRemainingTimeInMillis();
    if (typeof ms === 'number' && Number.isFinite(ms)) {
      remainingMs = ms;
    }
  } catch {
    remainingMs = 25_000;
  }
  return { remainingMs };
}

export function assertStrictAdminContextProjectKey(rawProjectKey: unknown): string {
  if (typeof rawProjectKey !== 'string') {
    throw new ValidationError('Strict Jira project key is required for Wave 7.5 diagnostics');
  }
  const normalized = rawProjectKey.trim().toUpperCase();
  if (!normalized || normalized === 'GLOBAL' || !/^[A-Z][A-Z0-9_]{0,19}$/.test(normalized)) {
    throw new ValidationError('Malformed or GLOBAL Jira project key rejected for Wave 7.5 diagnostics');
  }
  return normalized;
}

export function assertDiagnosticConfirmToken(confirm: unknown): void {
  if (confirm !== DIAG_CONFIRM_TOKEN) {
    throw new ValidationError(`Explicit confirmation '${DIAG_CONFIRM_TOKEN}' is required`);
  }
}

async function conditionalDeleteDiagLease(key: string, expectedOwner: string): Promise<void> {
  try {
    await kvs
      .transact()
      .delete(key, {
        entityName: MIGRATION_LEASE_ENTITY,
        conditions: new Filter<DiagLeaseRecord>().and('owner', FilterConditions.equalTo(expectedOwner)),
      })
      .execute();
  } catch {
    // Expected when key already expired/deleted or owned by the alternate test owner.
  }
}

async function runIsolatedKvsDiagnostics(runId: string): Promise<Wave75DiagnosticReport['kvsDiagnostics']> {
  const diagLeaseKey = `schema:migration:diag:wave75:${runId}`;
  const diagTtlKey = `schema:migration:diag:wave75:ttl:${runId}`;
  const ownerA = randomUUID();
  const ownerB = randomUUID();
  const entity = kvs.entity<DiagLeaseRecord>(MIGRATION_LEASE_ENTITY);

  const out: Wave75DiagnosticReport['kvsDiagnostics'] = {
    entityName: MIGRATION_LEASE_ENTITY,
    isolatedKeyPrefix: 'schema:migration:diag:wave75:',
    globalLeaseTouched: false,
    createFailIfExists: { passed: false },
    duplicateRejected: { passed: false },
    ownerRenew: { passed: false },
    staleRenewRejected: { passed: false },
    staleDeleteRejected: { passed: false },
    ownerDelete: { passed: false },
    ttlExpiryReacquire: { status: 'ERROR', elapsedMs: 0 },
    cleanupAttempted: false,
  };

  try {
    const now = Date.now();
    // 1. Entity creation with FAIL_IF_EXISTS
    try {
      await entity.set(
        diagLeaseKey,
        { owner: ownerA, acquiredAt: new Date(now).toISOString(), expiresAtIso: new Date(now + 30_000).toISOString() },
        { keyPolicy: 'FAIL_IF_EXISTS', ttl: { value: 30, unit: 'SECONDS' } },
      );
      out.createFailIfExists = { passed: true };
    } catch (err) {
      out.createFailIfExists = { passed: false, error: summarizeErrorSafe(err) };
    }

    // 2. Second acquisition rejected while lease exists
    try {
      await entity.set(
        diagLeaseKey,
        { owner: ownerB, acquiredAt: new Date().toISOString(), expiresAtIso: new Date(Date.now() + 30_000).toISOString() },
        { keyPolicy: 'FAIL_IF_EXISTS', ttl: { value: 30, unit: 'SECONDS' } },
      );
      out.duplicateRejected = { passed: false, observedOwnerMatch: 'OWNER_B' };
    } catch (err) {
      const current = await entity.get(diagLeaseKey);
      out.duplicateRejected = {
        passed: classifyOwner(current, ownerA, ownerB) === 'OWNER_A',
        error: summarizeErrorSafe(err),
        observedOwnerMatch: classifyOwner(current, ownerA, ownerB),
      };
    }

    // 3. Conditional owner renewal succeeds for ownerA
    try {
      await kvs
        .transact()
        .set(
          diagLeaseKey,
          { owner: ownerA, acquiredAt: new Date(now).toISOString(), expiresAtIso: new Date(Date.now() + 30_000).toISOString() },
          {
            entityName: MIGRATION_LEASE_ENTITY,
            conditions: new Filter<DiagLeaseRecord>().and('owner', FilterConditions.equalTo(ownerA)),
          },
          { ttl: { value: 30, unit: 'SECONDS' } },
        )
        .execute();
      out.ownerRenew = { passed: true };
    } catch (err) {
      out.ownerRenew = { passed: false, error: summarizeErrorSafe(err) };
    }

    // 4. Stale-owner conditional renewal fails without overwriting ownerA
    try {
      await kvs
        .transact()
        .set(
          diagLeaseKey,
          { owner: ownerB, acquiredAt: new Date().toISOString(), expiresAtIso: new Date(Date.now() + 30_000).toISOString() },
          {
            entityName: MIGRATION_LEASE_ENTITY,
            conditions: new Filter<DiagLeaseRecord>().and('owner', FilterConditions.equalTo(ownerB)),
          },
          { ttl: { value: 30, unit: 'SECONDS' } },
        )
        .execute();
      out.staleRenewRejected = { passed: false, observedOwnerMatch: 'OWNER_B' };
    } catch (err) {
      const current = await entity.get(diagLeaseKey);
      const ownerMatch = classifyOwner(current, ownerA, ownerB);
      out.staleRenewRejected = {
        passed: ownerMatch === 'OWNER_A',
        error: summarizeErrorSafe(err),
        observedOwnerMatch: ownerMatch,
      };
    }

    // 5. Stale-owner conditional delete fails without deleting ownerA lease
    try {
      await kvs
        .transact()
        .delete(diagLeaseKey, {
          entityName: MIGRATION_LEASE_ENTITY,
          conditions: new Filter<DiagLeaseRecord>().and('owner', FilterConditions.equalTo(ownerB)),
        })
        .execute();
      const current = await entity.get(diagLeaseKey);
      out.staleDeleteRejected = { passed: false, observedOwnerMatch: classifyOwner(current, ownerA, ownerB) };
    } catch (err) {
      const current = await entity.get(diagLeaseKey);
      const ownerMatch = classifyOwner(current, ownerA, ownerB);
      out.staleDeleteRejected = {
        passed: ownerMatch === 'OWNER_A',
        error: summarizeErrorSafe(err),
        observedOwnerMatch: ownerMatch,
      };
    }

    // 6. Owner conditional delete succeeds for ownerA
    try {
      await kvs
        .transact()
        .delete(diagLeaseKey, {
          entityName: MIGRATION_LEASE_ENTITY,
          conditions: new Filter<DiagLeaseRecord>().and('owner', FilterConditions.equalTo(ownerA)),
        })
        .execute();
      const current = await entity.get(diagLeaseKey);
      const ownerMatch = classifyOwner(current, ownerA, ownerB);
      out.ownerDelete = {
        passed: ownerMatch === 'ABSENT',
        observedOwnerMatch: ownerMatch,
      };
    } catch (err) {
      out.ownerDelete = { passed: false, error: summarizeErrorSafe(err) };
    }

    // 7. Short TTL expiry & reacquisition test bounded by remaining invocation timeout
    const ttlStart = Date.now();
    try {
      await entity.set(
        diagTtlKey,
        { owner: ownerA, acquiredAt: new Date(ttlStart).toISOString(), expiresAtIso: new Date(ttlStart + 2_000).toISOString() },
        { keyPolicy: 'FAIL_IF_EXISTS', ttl: { value: 2, unit: 'SECONDS' } },
      );

      let reacquired = false;
      let skippedMargin = false;
      let lastErr: SafeErrorSummary | undefined;

      for (const delayMs of TTL_POLL_DELAYS_MS) {
        const { remainingMs } = assertDevelopmentDiagnosticRuntime();
        if (remainingMs <= delayMs + CLEANUP_TIMEOUT_RESERVE_MS) {
          skippedMargin = true;
          break;
        }
        await new Promise((resolve) => setTimeout(resolve, delayMs));
        try {
          await entity.set(
            diagTtlKey,
            { owner: ownerB, acquiredAt: new Date().toISOString(), expiresAtIso: new Date(Date.now() + 5_000).toISOString() },
            { keyPolicy: 'FAIL_IF_EXISTS', ttl: { value: 5, unit: 'SECONDS' } },
          );
          reacquired = true;
          break;
        } catch (err) {
          lastErr = summarizeErrorSafe(err);
        }
      }

      out.ttlExpiryReacquire = {
        status: reacquired
          ? 'REACQUIRED_AFTER_TTL'
          : skippedMargin
            ? 'SKIPPED_TIMEOUT_MARGIN'
            : 'TTL_SWEEP_PENDING_AFTER_WAIT',
        elapsedMs: Date.now() - ttlStart,
        ...(lastErr && !reacquired ? { error: lastErr } : {}),
      };
    } catch (err) {
      out.ttlExpiryReacquire = {
        status: 'ERROR',
        elapsedMs: Date.now() - ttlStart,
        error: summarizeErrorSafe(err),
      };
    }
  } finally {
    out.cleanupAttempted = true;
    await conditionalDeleteDiagLease(diagLeaseKey, ownerA);
    await conditionalDeleteDiagLease(diagTtlKey, ownerB);
    await conditionalDeleteDiagLease(diagTtlKey, ownerA);
  }

  return out;
}

async function runReadOnlySqlInspection(): Promise<Wave75DiagnosticReport['sqlReadOnlyDiagnostics']> {
  const showTablesRes = await sql.prepare<Record<string, unknown>>('SHOW TABLES').execute();
  const tables = (showTablesRes.rows ?? [])
    .map((row) => Object.values(row)[0])
    .filter((v): v is string => typeof v === 'string')
    .sort();

  const migrationsTableExists = tables.includes('__migrations');
  let checkpoints: Array<{ name: string; rowCount: number; firstMigratedAt: string | null }> = [];
  let duplicateCheckpoints: string[] = [];
  let pendingMigrations: string[] = [...EXPECTED_MIGRATION_STEPS];

  if (migrationsTableExists) {
    const ckRes = await sql
      .prepare<{ name: string; row_count: number | string; first_migrated_at: unknown }>(
        `SELECT name, COUNT(*) AS row_count, MIN(migratedAt) AS first_migrated_at
         FROM __migrations
         GROUP BY name
         ORDER BY MIN(id) ASC
         LIMIT 100`,
      )
      .execute();

    checkpoints = (ckRes.rows ?? []).map((row) => ({
      name: String(row.name),
      rowCount: Number(row.row_count),
      firstMigratedAt: row.first_migrated_at ? String(row.first_migrated_at) : null,
    }));
    const appliedNames = new Set(checkpoints.map((c) => c.name));
    duplicateCheckpoints = checkpoints.filter((c) => c.rowCount > 1).map((c) => `${c.name} (${c.rowCount})`);
    pendingMigrations = EXPECTED_MIGRATION_STEPS.filter((step) => {
      if (step === 'v019b_sbom_serial_column' && appliedNames.has('v019a_sbom_serial_column')) {
        return false;
      }
      return !appliedNames.has(step);
    });
  }

  let sbomSerialColumnType: string | null = null;
  let sbomIndexes: Array<{ keyName: string; nonUnique: number; columnName: string; seqInIndex: number }> = [];
  if (tables.includes('rt_sbom_documents')) {
    const colRes = await sql
      .prepare<{ Type?: string; type?: string }>(`SHOW COLUMNS FROM rt_sbom_documents LIKE 'serial_number'`)
      .execute();
    const colRow = colRes.rows?.[0];
    sbomSerialColumnType = colRow ? String(colRow.Type ?? colRow.type ?? 'unknown') : null;

    const idxRes = await sql
      .prepare<{
        Key_name?: string;
        Non_unique?: number | string;
        Column_name?: string;
        Seq_in_index?: number | string;
      }>(`SHOW INDEX FROM rt_sbom_documents`)
      .execute();
    sbomIndexes = (idxRes.rows ?? []).map((r) => ({
      keyName: String(r.Key_name ?? ''),
      nonUnique: Number(r.Non_unique ?? 0),
      columnName: String(r.Column_name ?? ''),
      seqInIndex: Number(r.Seq_in_index ?? 0),
    }));
  }

  let lotUnitCostColumnType: string | null = null;
  if (tables.includes('rt_component_lots')) {
    const lotColRes = await sql
      .prepare<{ Type?: string; type?: string }>(`SHOW COLUMNS FROM rt_component_lots LIKE 'unit_cost_usd'`)
      .execute();
    const lotRow = lotColRes.rows?.[0];
    lotUnitCostColumnType = lotRow ? String(lotRow.Type ?? lotRow.type ?? 'unknown') : null;
  }

  return {
    ddlExecuted: false,
    ensureSchemaCalled: false,
    tables,
    migrationsTableExists,
    checkpoints,
    duplicateCheckpoints,
    pendingMigrations,
    sbomSerialColumnType,
    sbomIndexes,
    lotUnitCostColumnType,
  };
}

/**
 * Executes Wave 7.5 read-only SQL inspection and isolated KVS migration-lease diagnostics.
 * Never calls ensureSchema(), never executes DDL, never modifies tenant tables, and never touches
 * the global migration lease key.
 */
export async function runWave75ReadOnlyDiagnostics(): Promise<Wave75DiagnosticReport> {
  assertDevelopmentDiagnosticRuntime();
  const runId = randomUUID();
  const kvsDiagnostics = await runIsolatedKvsDiagnostics(runId);
  const sqlReadOnlyDiagnostics = await runReadOnlySqlInspection();

  return {
    environmentVerified: 'DEVELOPMENT',
    runId,
    executedAt: new Date().toISOString(),
    kvsDiagnostics,
    sqlReadOnlyDiagnostics,
  };
}
