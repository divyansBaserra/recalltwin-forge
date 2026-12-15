import { randomUUID } from 'node:crypto';
import { Filter, FilterConditions, kvs } from '@forge/kvs';
import { migrationRunner, sql } from '@forge/sql';

export class SbomSchemaMigrationError extends Error {
  readonly duplicates: ReadonlyArray<{ projectKey: string; serialNumber: string; bomVersion: number; count: number }>;

  constructor(
    message: string,
    duplicates: ReadonlyArray<{ projectKey: string; serialNumber: string; bomVersion: number; count: number }> = [],
  ) {
    super(message);
    this.name = 'SbomSchemaMigrationError';
    this.duplicates = duplicates;
  }
}

const MIGRATION_LEASE_ENTITY = 'migration-lease';
const MIGRATION_LEASE_KEY = 'schema:migration:global:lease';
const MIGRATION_LEASE_TTL_SECONDS = 60;
const MIGRATION_LEASE_SAFETY_MARGIN_MS = 15_000;
const MIGRATION_LEASE_POLL_DELAYS_MS = [25, 50, 75] as const;

interface MigrationLeaseRecord {
  owner: string;
  acquiredAt: string;
  expiresAtIso: string;
}

interface MigrationLeaseState {
  owner: string;
  acquiredAt: string;
  expiresAtMs: number;
  leaseLost: boolean;
}

interface MigrationStep {
  readonly name: string;
  readonly statement: string;
  readonly alreadyAppliedErrnos: readonly number[];
  readonly alreadyAppliedTexts: readonly string[];
}

const CREATE_TABLE_ERRNOS = [1050] as const;
const CREATE_TABLE_TEXTS = ['ER_TABLE_EXISTS_ERROR', 'already exists'] as const;
const ADD_COLUMN_ERRNOS = [1060] as const;
const ADD_COLUMN_TEXTS = ['ER_DUP_FIELDNAME', 'Duplicate column name'] as const;

const V001_V018_STEPS: readonly MigrationStep[] = [
  {
    name: 'v001_suppliers_and_lots',
    statement: `CREATE TABLE IF NOT EXISTS rt_suppliers (
        id VARCHAR(64) PRIMARY KEY,
        name VARCHAR(128) NOT NULL,
        tier VARCHAR(16) NOT NULL,
        region VARCHAR(64) NOT NULL,
        risk_rating INT NOT NULL,
        backup_supplier_id VARCHAR(64) NULL
      )`,
    alreadyAppliedErrnos: CREATE_TABLE_ERRNOS,
    alreadyAppliedTexts: CREATE_TABLE_TEXTS,
  },
  {
    name: 'v002_component_lots',
    statement: `CREATE TABLE IF NOT EXISTS rt_component_lots (
        id VARCHAR(64) PRIMARY KEY,
        lot_code VARCHAR(64) NOT NULL,
        part_number VARCHAR(64) NOT NULL,
        part_name VARCHAR(128) NOT NULL,
        supplier_id VARCHAR(64) NOT NULL,
        firmware_version VARCHAR(64) NULL,
        status VARCHAR(24) NOT NULL,
        unit_count INT NOT NULL,
        unit_cost_usd INT NOT NULL
      )`,
    alreadyAppliedErrnos: CREATE_TABLE_ERRNOS,
    alreadyAppliedTexts: CREATE_TABLE_TEXTS,
  },
  {
    name: 'v003_assemblies_and_edges',
    statement: `CREATE TABLE IF NOT EXISTS rt_assemblies (
        id VARCHAR(64) PRIMARY KEY,
        name VARCHAR(128) NOT NULL,
        product_line VARCHAR(64) NOT NULL,
        regulated_standard VARCHAR(32) NOT NULL,
        sla_penalty_per_day_usd INT NOT NULL
      )`,
    alreadyAppliedErrnos: CREATE_TABLE_ERRNOS,
    alreadyAppliedTexts: CREATE_TABLE_TEXTS,
  },
  {
    name: 'v004_edges_artifacts_audit',
    statement: `CREATE TABLE IF NOT EXISTS rt_lot_edges (
        edge_key VARCHAR(160) PRIMARY KEY,
        source_id VARCHAR(64) NOT NULL,
        target_id VARCHAR(64) NOT NULL,
        relation VARCHAR(32) NOT NULL
      )`,
    alreadyAppliedErrnos: CREATE_TABLE_ERRNOS,
    alreadyAppliedTexts: CREATE_TABLE_TEXTS,
  },
  {
    name: 'v005_linked_artifacts',
    statement: `CREATE TABLE IF NOT EXISTS rt_linked_artifacts (
        id VARCHAR(64) PRIMARY KEY,
        kind VARCHAR(32) NOT NULL,
        external_key VARCHAR(64) NOT NULL,
        title VARCHAR(255) NOT NULL,
        owner_account_id VARCHAR(128) NULL,
        owner_name VARCHAR(128) NULL,
        status VARCHAR(32) NULL,
        url VARCHAR(512) NULL
      )`,
    alreadyAppliedErrnos: CREATE_TABLE_ERRNOS,
    alreadyAppliedTexts: CREATE_TABLE_TEXTS,
  },
  {
    name: 'v006_audit_events',
    statement: `CREATE TABLE IF NOT EXISTS rt_audit_events (
        id VARCHAR(64) PRIMARY KEY,
        lot_id VARCHAR(64) NOT NULL,
        actor_account_id VARCHAR(128) NOT NULL,
        action_type VARCHAR(48) NOT NULL,
        detail VARCHAR(512) NOT NULL,
        created_at VARCHAR(40) NOT NULL
      )`,
    alreadyAppliedErrnos: CREATE_TABLE_ERRNOS,
    alreadyAppliedTexts: CREATE_TABLE_TEXTS,
  },
  {
    name: 'v007_supplier_capacity',
    statement: `ALTER TABLE rt_suppliers ADD COLUMN max_weekly_capacity_units INT NULL`,
    alreadyAppliedErrnos: ADD_COLUMN_ERRNOS,
    alreadyAppliedTexts: ADD_COLUMN_TEXTS,
  },
  {
    name: 'v008_lot_cost_double',
    statement: `ALTER TABLE rt_component_lots MODIFY COLUMN unit_cost_usd DOUBLE NOT NULL`,
    alreadyAppliedErrnos: [],
    alreadyAppliedTexts: [],
  },
  {
    name: 'v009_project_scope_lots',
    statement: `ALTER TABLE rt_component_lots ADD COLUMN project_key VARCHAR(32) NOT NULL DEFAULT 'GLOBAL'`,
    alreadyAppliedErrnos: ADD_COLUMN_ERRNOS,
    alreadyAppliedTexts: ADD_COLUMN_TEXTS,
  },
  {
    name: 'v010_project_scope_assemblies',
    statement: `ALTER TABLE rt_assemblies ADD COLUMN project_key VARCHAR(32) NOT NULL DEFAULT 'GLOBAL'`,
    alreadyAppliedErrnos: ADD_COLUMN_ERRNOS,
    alreadyAppliedTexts: ADD_COLUMN_TEXTS,
  },
  {
    name: 'v011_project_scope_edges',
    statement: `ALTER TABLE rt_lot_edges ADD COLUMN project_key VARCHAR(32) NOT NULL DEFAULT 'GLOBAL'`,
    alreadyAppliedErrnos: ADD_COLUMN_ERRNOS,
    alreadyAppliedTexts: ADD_COLUMN_TEXTS,
  },
  {
    name: 'v012_project_scope_artifacts',
    statement: `ALTER TABLE rt_linked_artifacts ADD COLUMN project_key VARCHAR(32) NOT NULL DEFAULT 'GLOBAL'`,
    alreadyAppliedErrnos: ADD_COLUMN_ERRNOS,
    alreadyAppliedTexts: ADD_COLUMN_TEXTS,
  },
  {
    name: 'v013_project_scope_audit',
    statement: `ALTER TABLE rt_audit_events ADD COLUMN project_key VARCHAR(32) NOT NULL DEFAULT 'GLOBAL'`,
    alreadyAppliedErrnos: ADD_COLUMN_ERRNOS,
    alreadyAppliedTexts: ADD_COLUMN_TEXTS,
  },
  {
    name: 'v014_project_scope_suppliers',
    statement: `ALTER TABLE rt_suppliers ADD COLUMN project_key VARCHAR(32) NOT NULL DEFAULT 'GLOBAL'`,
    alreadyAppliedErrnos: ADD_COLUMN_ERRNOS,
    alreadyAppliedTexts: ADD_COLUMN_TEXTS,
  },
  {
    name: 'v015_package_identities',
    statement: `CREATE TABLE IF NOT EXISTS rt_package_identities (
        lot_id VARCHAR(64) PRIMARY KEY,
        project_key VARCHAR(32) NOT NULL,
        identity_kind VARCHAR(24) NOT NULL,
        artifact_key_sha256 CHAR(64) NOT NULL,
        canonical_artifact_identity TEXT NOT NULL,
        canonical_purl TEXT NULL,
        raw_purl TEXT NULL,
        ecosystem VARCHAR(32) NOT NULL,
        namespace VARCHAR(255) NULL,
        package_name VARCHAR(255) NOT NULL,
        version_string VARCHAR(128) NULL,
        registry_origin VARCHAR(512) NOT NULL,
        registry_trust VARCHAR(24) NOT NULL,
        digest_alg VARCHAR(24) NULL,
        digest_hex VARCHAR(128) NULL,
        qualifiers_json TEXT NULL,
        registry_alias VARCHAR(512) NULL,
        UNIQUE KEY uq_rt_pkg_id_proj_key (project_key, artifact_key_sha256),
        KEY idx_rt_pkg_id_proj_alias (project_key, registry_alias(159))
      )`,
    alreadyAppliedErrnos: CREATE_TABLE_ERRNOS,
    alreadyAppliedTexts: CREATE_TABLE_TEXTS,
  },
  {
    name: 'v016_sbom_documents',
    statement: `CREATE TABLE IF NOT EXISTS rt_sbom_documents (
        id VARCHAR(64) PRIMARY KEY,
        project_key VARCHAR(32) NOT NULL,
        bom_format VARCHAR(32) NOT NULL,
        spec_version VARCHAR(16) NOT NULL,
        serial_number VARCHAR(255) NULL,
        bom_version INT NOT NULL,
        payload_sha256 CHAR(64) NOT NULL,
        lifecycle_state VARCHAR(24) NOT NULL,
        component_count INT NOT NULL,
        edge_count INT NOT NULL,
        error_summary VARCHAR(512) NULL,
        ingested_by VARCHAR(128) NOT NULL,
        created_at VARCHAR(40) NOT NULL,
        updated_at VARCHAR(40) NOT NULL,
        UNIQUE KEY uq_rt_sbom_doc_proj_sha (project_key, payload_sha256),
        KEY idx_rt_sbom_doc_proj_serial (project_key, serial_number(128), bom_version)
      )`,
    alreadyAppliedErrnos: CREATE_TABLE_ERRNOS,
    alreadyAppliedTexts: CREATE_TABLE_TEXTS,
  },
  {
    name: 'v017_sbom_components',
    statement: `CREATE TABLE IF NOT EXISTS rt_sbom_components (
        membership_key VARCHAR(64) PRIMARY KEY,
        project_key VARCHAR(32) NOT NULL,
        sbom_id VARCHAR(64) NOT NULL,
        lot_id VARCHAR(64) NOT NULL,
        bom_ref VARCHAR(255) NULL,
        component_role VARCHAR(24) NOT NULL,
        component_type VARCHAR(32) NOT NULL,
        raw_purl TEXT NULL,
        KEY idx_rt_sbom_comp_sbom (project_key, sbom_id),
        KEY idx_rt_sbom_comp_lot (project_key, lot_id)
      )`,
    alreadyAppliedErrnos: CREATE_TABLE_ERRNOS,
    alreadyAppliedTexts: CREATE_TABLE_TEXTS,
  },
  {
    name: 'v018_edge_evidence',
    statement: `CREATE TABLE IF NOT EXISTS rt_edge_evidence (
        evidence_key VARCHAR(64) PRIMARY KEY,
        project_key VARCHAR(32) NOT NULL,
        edge_key VARCHAR(160) NOT NULL,
        sbom_id VARCHAR(64) NOT NULL,
        source_id VARCHAR(64) NOT NULL,
        target_id VARCHAR(64) NOT NULL,
        relation VARCHAR(32) NOT NULL,
        observed_at VARCHAR(40) NOT NULL,
        KEY idx_rt_edge_ev_proj_edge (project_key, edge_key(159)),
        KEY idx_rt_edge_ev_proj_sbom (project_key, sbom_id)
      )`,
    alreadyAppliedErrnos: CREATE_TABLE_ERRNOS,
    alreadyAppliedTexts: CREATE_TABLE_TEXTS,
  },
];

// Keep v001-v018 registered on Forge's migrationRunner for manifest/runner parity while executing under our unified lease.
for (const step of V001_V018_STEPS) {
  migrationRunner.enqueue(step.name, step.statement);
}

const V019_STEPS: readonly MigrationStep[] = [
  {
    name: 'v019_sbom_serial_unique',
    statement: `ALTER TABLE rt_sbom_documents ADD UNIQUE KEY uq_rt_sbom_doc_proj_serial (project_key, serial_number, bom_version)`,
    alreadyAppliedErrnos: [1061],
    alreadyAppliedTexts: ['ER_DUP_KEYNAME', 'Duplicate key name'],
  },
  {
    name: 'v019b_sbom_serial_column',
    statement: `ALTER TABLE rt_sbom_documents MODIFY COLUMN serial_number VARCHAR(150) NULL`,
    alreadyAppliedErrnos: [],
    alreadyAppliedTexts: [],
  },
  {
    name: 'v019c_sbom_serial_drop_legacy_idx',
    statement: `ALTER TABLE rt_sbom_documents DROP INDEX idx_rt_sbom_doc_proj_serial`,
    alreadyAppliedErrnos: [1091],
    alreadyAppliedTexts: [
      'ER_CANT_DROP_FIELD_OR_KEY',
      "Can't DROP",
      "index idx_rt_sbom_doc_proj_serial doesn't exist",
    ],
  },
];

const V020_VULN_STEPS: readonly MigrationStep[] = [
  {
    name: 'v020_advisories',
    statement: `CREATE TABLE IF NOT EXISTS rt_advisories (
      id VARCHAR(64) PRIMARY KEY,
      project_key VARCHAR(32) NOT NULL,
      advisory_key_sha256 VARCHAR(64) NOT NULL,
      source_name VARCHAR(128) NOT NULL,
      primary_id VARCHAR(128) NOT NULL,
      source_url VARCHAR(512) NULL,
      aliases_json TEXT NULL,
      primary_severity VARCHAR(16) NOT NULL,
      cvss_version VARCHAR(16) NULL,
      cvss_score DECIMAL(4,1) NULL,
      cvss_vector VARCHAR(160) NULL,
      ratings_json TEXT NULL,
      cwes_json TEXT NULL,
      summary VARCHAR(512) NULL,
      description TEXT NULL,
      references_json TEXT NULL,
      recommendation_text TEXT NULL,
      published_at VARCHAR(40) NULL,
      updated_at VARCHAR(40) NULL,
      ingested_updated_at VARCHAR(40) NOT NULL,
      UNIQUE KEY uq_rt_advisories_proj_key (project_key, advisory_key_sha256),
      UNIQUE KEY uq_rt_advisories_proj_primary (project_key, primary_id),
      KEY idx_rt_advisories_proj_sev (project_key, primary_severity)
    )`,
    alreadyAppliedErrnos: CREATE_TABLE_ERRNOS,
    alreadyAppliedTexts: CREATE_TABLE_TEXTS,
  },
  {
    name: 'v021_package_findings',
    statement: `CREATE TABLE IF NOT EXISTS rt_package_findings (
      id VARCHAR(64) PRIMARY KEY,
      project_key VARCHAR(32) NOT NULL,
      lot_id VARCHAR(64) NOT NULL,
      advisory_id VARCHAR(64) NOT NULL,
      applicability_status VARCHAR(24) NOT NULL,
      match_confidence VARCHAR(24) NOT NULL,
      evidence_source VARCHAR(32) NOT NULL,
      analysis_state VARCHAR(32) NULL,
      analysis_justification VARCHAR(64) NULL,
      analysis_detail TEXT NULL,
      affected_range_raw VARCHAR(2048) NULL,
      fixed_version VARCHAR(128) NULL,
      fix_provenance VARCHAR(32) NOT NULL,
      recommended_upgrade VARCHAR(512) NULL,
      source_sbom_id VARCHAR(64) NULL,
      created_by VARCHAR(128) NOT NULL,
      updated_by VARCHAR(128) NOT NULL,
      created_at VARCHAR(40) NOT NULL,
      updated_at VARCHAR(40) NOT NULL,
      UNIQUE KEY uq_rt_pkg_finding_proj_lot_adv (project_key, lot_id, advisory_id),
      KEY idx_rt_pkg_finding_proj_lot (project_key, lot_id),
      KEY idx_rt_pkg_finding_proj_status (project_key, applicability_status)
    )`,
    alreadyAppliedErrnos: CREATE_TABLE_ERRNOS,
    alreadyAppliedTexts: CREATE_TABLE_TEXTS,
  },
  {
    name: 'v022_finding_observations',
    statement: `CREATE TABLE IF NOT EXISTS rt_finding_observations (
      observation_key VARCHAR(64) PRIMARY KEY,
      project_key VARCHAR(32) NOT NULL,
      finding_id VARCHAR(64) NOT NULL,
      sbom_id VARCHAR(64) NOT NULL,
      lot_id VARCHAR(64) NOT NULL,
      advisory_id VARCHAR(64) NOT NULL,
      applicability_status VARCHAR(24) NOT NULL,
      match_confidence VARCHAR(24) NOT NULL,
      analysis_state VARCHAR(32) NULL,
      affected_range_raw VARCHAR(2048) NULL,
      fixed_version VARCHAR(128) NULL,
      fix_provenance VARCHAR(32) NOT NULL,
      observed_at VARCHAR(40) NOT NULL,
      UNIQUE KEY uq_rt_finding_obs_proj_sbom_find (project_key, sbom_id, finding_id),
      KEY idx_rt_finding_obs_proj_sbom (project_key, sbom_id),
      KEY idx_rt_finding_obs_proj_finding (project_key, finding_id)
    )`,
    alreadyAppliedErrnos: CREATE_TABLE_ERRNOS,
    alreadyAppliedTexts: CREATE_TABLE_TEXTS,
  },
];

function filterPendingSteps(
  steps: readonly MigrationStep[],
  appliedNames: ReadonlySet<string>,
): readonly MigrationStep[] {
  return steps.filter((step) => {
    if (step.name === 'v019b_sbom_serial_column' && appliedNames.has('v019a_sbom_serial_column')) {
      return false;
    }
    return !appliedNames.has(step.name);
  });
}

function hasPendingMigrations(appliedNames: ReadonlySet<string> | null): boolean {
  if (appliedNames === null) {
    return true;
  }
  return (
    filterPendingSteps(V001_V018_STEPS, appliedNames).length > 0 ||
    filterPendingSteps(V019_STEPS, appliedNames).length > 0 ||
    filterPendingSteps(V020_VULN_STEPS, appliedNames).length > 0
  );
}

async function listAppliedMigrationNamesSafely(): Promise<Set<string> | null> {
  try {
    const applied = await migrationRunner.list();
    return new Set(applied.map((entry) => entry.name));
  } catch (err) {
    if (matchesDdlAlreadyApplied(err, [1146], ['ER_NO_SUCH_TABLE', "doesn't exist"])) {
      return null;
    }
    throw err;
  }
}

async function listAppliedMigrationNames(): Promise<Set<string>> {
  const applied = await migrationRunner.list();
  return new Set(applied.map((entry) => entry.name));
}

function matchesDdlAlreadyApplied(
  err: unknown,
  errnos: readonly number[],
  texts: readonly string[],
): boolean {
  if (!err || typeof err !== 'object' || (errnos.length === 0 && texts.length === 0)) {
    return false;
  }
  const e = err as {
    code?: unknown;
    errno?: unknown;
    message?: unknown;
    cause?: { code?: unknown; errno?: unknown; message?: unknown };
    context?: { debug?: { code?: unknown; errno?: unknown; message?: unknown } };
  };
  const observedErrnos = [e.errno, e.cause?.errno, e.context?.debug?.errno];
  if (observedErrnos.some((n) => typeof n === 'number' && errnos.includes(n))) {
    return true;
  }
  const textBlob = [
    String(e.code ?? ''),
    String(e.message ?? ''),
    String(e.cause?.code ?? ''),
    String(e.cause?.message ?? ''),
    String(e.context?.debug?.code ?? ''),
    String(e.context?.debug?.message ?? ''),
  ].join(' ');
  return texts.some((token) => textBlob.includes(token));
}

function isKvsKeyExistsConflict(err: unknown): boolean {
  if (!err || typeof err !== 'object') {
    return false;
  }
  const e = err as {
    code?: unknown;
    message?: unknown;
    responseDetails?: { status?: unknown };
  };
  const status = e.responseDetails?.status;
  if (status === 409 || status === 412) {
    return true;
  }
  const combined = `${String(e.code ?? '')} ${String(e.message ?? '')}`.toUpperCase();
  return (
    combined.includes('KEY_ALREADY_EXISTS') ||
    combined.includes('ALREADY_EXISTS') ||
    combined.includes('FAIL_IF_EXISTS') ||
    combined.includes('CONFLICT') ||
    combined.includes('ALREADY EXISTS')
  );
}

function isKvsTransactionConflict(err: unknown): boolean {
  if (isKvsKeyExistsConflict(err)) {
    return true;
  }
  if (!err || typeof err !== 'object') {
    return false;
  }
  const e = err as {
    code?: unknown;
    message?: unknown;
  };
  const combined = `${String(e.code ?? '')} ${String(e.message ?? '')}`.toUpperCase();
  return (
    combined.includes('CONDITION_FAILED') ||
    combined.includes('TRANSACTION_CONDITION_FAILED') ||
    combined.includes('CHECK_FAILED') ||
    combined.includes('OPTIMISTIC_LOCK') ||
    combined.includes('PRECONDITION')
  );
}

/**
 * Inspects rt_sbom_documents before v019 enforces uniqueness or narrows serial_number.
 * Never deletes or mutates SBOM documents, memberships, or edge evidence automatically;
 * any conflicting non-null (project_key, serial_number, bom_version) group or oversized
 * serial_number fails the migration cleanly with deterministic diagnostics.
 */
async function assertSafeForV019SbomSerialMigration(pendingStepNames: ReadonlySet<string>): Promise<void> {
  if (pendingStepNames.has('v019_sbom_serial_unique')) {
    const dupGroups = await sql
      .prepare<{ project_key: string; serial_number: string; bom_version: number; dup_count: number }>(
        `SELECT project_key, serial_number, bom_version, COUNT(*) AS dup_count
         FROM rt_sbom_documents
         WHERE serial_number IS NOT NULL
         GROUP BY project_key, serial_number, bom_version
         HAVING COUNT(*) > 1
         ORDER BY project_key ASC, serial_number ASC, bom_version ASC
         LIMIT 25`,
      )
      .execute();
    if (dupGroups.rows.length > 0) {
      const duplicates = dupGroups.rows.map((r) => ({
        projectKey: r.project_key,
        serialNumber: r.serial_number,
        bomVersion: Number(r.bom_version),
        count: Number(r.dup_count),
      }));
      const summary = duplicates
        .map((d) => `${d.projectKey}:${d.serialNumber}@v${d.bomVersion} (${d.count} rows)`)
        .join(', ');
      throw new SbomSchemaMigrationError(
        `Cannot apply v019_sbom_serial_unique: duplicate non-null (project_key, serial_number, bom_version) identities exist [${summary}]. Non-destructive halt: all SBOM documents, memberships, and edge evidence preserved for operator reconciliation.`,
        duplicates,
      );
    }
  }

  if (pendingStepNames.has('v019b_sbom_serial_column')) {
    const longSerials = await sql
      .prepare<{ id: string; project_key: string; serial_len: number }>(
        `SELECT id, project_key, CHAR_LENGTH(serial_number) AS serial_len
         FROM rt_sbom_documents
         WHERE serial_number IS NOT NULL AND CHAR_LENGTH(serial_number) > 150
         ORDER BY id ASC LIMIT 10`,
      )
      .execute();
    if (longSerials.rows.length > 0) {
      const sample = longSerials.rows
        .map((r) => `${r.project_key}/${r.id} (${Number(r.serial_len)} chars)`)
        .join(', ');
      throw new SbomSchemaMigrationError(
        `Cannot apply v019b_sbom_serial_column: existing serial_number exceeds 150 chars (${sample}). All SBOM records preserved.`,
      );
    }
  }
}

async function tryAcquireMigrationLease(leaseOwner: string): Promise<MigrationLeaseState | null> {
  const nowMs = Date.now();
  const expiresAtMs = nowMs + MIGRATION_LEASE_TTL_SECONDS * 1000;
  const record: MigrationLeaseRecord = {
    owner: leaseOwner,
    acquiredAt: new Date(nowMs).toISOString(),
    expiresAtIso: new Date(expiresAtMs).toISOString(),
  };
  const entity = kvs.entity<MigrationLeaseRecord>(MIGRATION_LEASE_ENTITY);
  try {
    await entity.set(MIGRATION_LEASE_KEY, record, {
      keyPolicy: 'FAIL_IF_EXISTS',
      ttl: { value: MIGRATION_LEASE_TTL_SECONDS, unit: 'SECONDS' },
    });
    return {
      owner: record.owner,
      acquiredAt: record.acquiredAt,
      expiresAtMs,
      leaseLost: false,
    };
  } catch (err) {
    if (!isKvsKeyExistsConflict(err)) {
      throw err;
    }
  }

  // Forge TTL deletion is asynchronous; reclaim demonstrably expired unswept leases atomically.
  const existing = await entity.get(MIGRATION_LEASE_KEY);
  if (
    !existing ||
    typeof existing.owner !== 'string' ||
    existing.owner.length === 0 ||
    typeof existing.expiresAtIso !== 'string'
  ) {
    return null;
  }
  const observedExpiresAtMs = Date.parse(existing.expiresAtIso);
  const takeoverNowMs = Date.now();
  if (!Number.isFinite(observedExpiresAtMs) || takeoverNowMs < observedExpiresAtMs) {
    return null;
  }

  const takeoverExpiresAtMs = takeoverNowMs + MIGRATION_LEASE_TTL_SECONDS * 1000;
  const takeoverRecord: MigrationLeaseRecord = {
    owner: leaseOwner,
    acquiredAt: new Date(takeoverNowMs).toISOString(),
    expiresAtIso: new Date(takeoverExpiresAtMs).toISOString(),
  };
  try {
    await kvs
      .transact()
      .set(
        MIGRATION_LEASE_KEY,
        takeoverRecord,
        {
          entityName: MIGRATION_LEASE_ENTITY,
          conditions: new Filter<MigrationLeaseRecord>()
            .and('owner', FilterConditions.equalTo(existing.owner))
            .and('expiresAtIso', FilterConditions.equalTo(existing.expiresAtIso)),
        },
        { ttl: { value: MIGRATION_LEASE_TTL_SECONDS, unit: 'SECONDS' } },
      )
      .execute();
    return {
      owner: takeoverRecord.owner,
      acquiredAt: takeoverRecord.acquiredAt,
      expiresAtMs: takeoverExpiresAtMs,
      leaseLost: false,
    };
  } catch (takeoverErr) {
    if (isKvsTransactionConflict(takeoverErr)) {
      return null;
    }
    throw takeoverErr;
  }
}

/**
 * Verifies local lease deadline and performs atomic owner-conditional renewal in Forge KVS
 * before dispatching any DDL or checkpoint write.
 *
 * Platform limitation: @forge/sql executes each statement over stateless HTTP with no
 * DB session fencing token, so an already-in-flight SQL DDL request cannot be aborted mid-flight
 * on lease expiry; this guard ensures no further DDL or checkpoint request is dispatched after
 * deadline expiry or ownership loss, while idempotent/duplicate-safe DDL allows safe recovery.
 */
async function ensureLeaseValidBeforeDispatch(state: MigrationLeaseState): Promise<void> {
  if (state.leaseLost) {
    throw new SbomSchemaMigrationError(
      'Schema migration lease ownership was lost; aborting remaining steps cleanly.',
    );
  }
  const nowMs = Date.now();
  const remainingMs = state.expiresAtMs - nowMs;
  if (remainingMs <= 0) {
    state.leaseLost = true;
    throw new SbomSchemaMigrationError(
      'Schema migration lease expired during execution; aborting remaining steps cleanly.',
    );
  }
  if (remainingMs > MIGRATION_LEASE_SAFETY_MARGIN_MS) {
    return;
  }

  const renewedNowMs = Date.now();
  if (renewedNowMs >= state.expiresAtMs) {
    state.leaseLost = true;
    throw new SbomSchemaMigrationError(
      'Schema migration lease expired before renewal; aborting remaining steps cleanly.',
    );
  }
  const renewedExpiresAtMs = renewedNowMs + MIGRATION_LEASE_TTL_SECONDS * 1000;
  const renewedRecord: MigrationLeaseRecord = {
    owner: state.owner,
    acquiredAt: state.acquiredAt,
    expiresAtIso: new Date(renewedExpiresAtMs).toISOString(),
  };
  try {
    await kvs
      .transact()
      .set(
        MIGRATION_LEASE_KEY,
        renewedRecord,
        {
          entityName: MIGRATION_LEASE_ENTITY,
          conditions: new Filter<MigrationLeaseRecord>().and('owner', FilterConditions.equalTo(state.owner)),
        },
        { ttl: { value: MIGRATION_LEASE_TTL_SECONDS, unit: 'SECONDS' } },
      )
      .execute();
    state.expiresAtMs = renewedExpiresAtMs;
  } catch (err) {
    state.leaseLost = true;
    throw new SbomSchemaMigrationError(
      `Schema migration lease ownership check/renewal failed; aborting remaining steps cleanly (${err instanceof Error ? err.message : String(err)}).`,
    );
  }
}

async function releaseMigrationLease(state: MigrationLeaseState): Promise<void> {
  if (state.leaseLost || Date.now() >= state.expiresAtMs) {
    // Do not attempt delete once local lease ownership is lost or expired; KVS TTL bounds cleanup.
    return;
  }
  try {
    await kvs
      .transact()
      .delete(MIGRATION_LEASE_KEY, {
        entityName: MIGRATION_LEASE_ENTITY,
        conditions: new Filter<MigrationLeaseRecord>().and('owner', FilterConditions.equalTo(state.owner)),
      })
      .execute();
  } catch {
    // Atomic condition rejection (ownership changed / expired) or transient KVS error is safe to ignore here.
  }
}

async function executeMigrationStepBatch(
  steps: readonly MigrationStep[],
  leaseState: MigrationLeaseState,
): Promise<void> {
  for (const step of steps) {
    await ensureLeaseValidBeforeDispatch(leaseState);
    try {
      await sql.executeDDL(step.statement);
    } catch (err) {
      if (!matchesDdlAlreadyApplied(err, step.alreadyAppliedErrnos, step.alreadyAppliedTexts)) {
        throw err;
      }
    }
    await ensureLeaseValidBeforeDispatch(leaseState);
    const currentApplied = await listAppliedMigrationNames();
    if (!currentApplied.has(step.name)) {
      await sql.prepare(`INSERT INTO __migrations (name) VALUES (?)`).bindParams(step.name).execute();
    }
  }
}

let pendingMigration: Promise<void> | null = null;
let sbomSchemaVerifiedInIsolate = false;

async function runMigrations(): Promise<void> {
  sbomSchemaVerifiedInIsolate = false;

  const initialApplied = await listAppliedMigrationNamesSafely();
  if (!hasPendingMigrations(initialApplied)) {
    sbomSchemaVerifiedInIsolate = true;
    return;
  }

  const leaseOwner = randomUUID();
  let leaseState = await tryAcquireMigrationLease(leaseOwner);
  if (!leaseState) {
    for (const delayMs of MIGRATION_LEASE_POLL_DELAYS_MS) {
      await new Promise((resolve) => setTimeout(resolve, delayMs));
      const latestApplied = await listAppliedMigrationNamesSafely();
      if (!hasPendingMigrations(latestApplied)) {
        sbomSchemaVerifiedInIsolate = true;
        return;
      }
      leaseState = await tryAcquireMigrationLease(leaseOwner);
      if (leaseState) {
        break;
      }
    }
  }

  if (!leaseState) {
    throw new SbomSchemaMigrationError(
      'Schema migration is currently in progress in another isolate; retry shortly.',
    );
  }

  try {
    await ensureLeaseValidBeforeDispatch(leaseState);
    await migrationRunner.initialize();

    // Re-check applied checkpoints after acquiring the cross-isolate lease.
    const appliedAfterLock = await listAppliedMigrationNames();

    const pendingV001V018 = filterPendingSteps(V001_V018_STEPS, appliedAfterLock);
    if (pendingV001V018.length > 0) {
      await executeMigrationStepBatch(pendingV001V018, leaseState);
    }

    const appliedBeforeV019 =
      pendingV001V018.length > 0 ? await listAppliedMigrationNames() : appliedAfterLock;
    const pendingV019 = filterPendingSteps(V019_STEPS, appliedBeforeV019);
    if (pendingV019.length > 0) {
      await ensureLeaseValidBeforeDispatch(leaseState);
      await assertSafeForV019SbomSerialMigration(new Set(pendingV019.map((s) => s.name)));
      await executeMigrationStepBatch(pendingV019, leaseState);
    }

    const appliedBeforeV020 =
      pendingV019.length > 0 ? await listAppliedMigrationNames() : appliedBeforeV019;
    const pendingV020 = filterPendingSteps(V020_VULN_STEPS, appliedBeforeV020);
    if (pendingV020.length > 0) {
      await executeMigrationStepBatch(pendingV020, leaseState);
    }

    const finalApplied = await listAppliedMigrationNames();
    const stillPending = [
      ...filterPendingSteps(V001_V018_STEPS, finalApplied),
      ...filterPendingSteps(V019_STEPS, finalApplied),
      ...filterPendingSteps(V020_VULN_STEPS, finalApplied),
    ];
    if (stillPending.length > 0) {
      throw new SbomSchemaMigrationError(
        `Schema migration checkpoints incomplete after execution: ${stillPending.map((s) => s.name).join(', ')}`,
      );
    }
    sbomSchemaVerifiedInIsolate = true;
  } finally {
    await releaseMigrationLease(leaseState);
  }
}

export async function ensureSchema(): Promise<void> {
  if (!pendingMigration) {
    pendingMigration = runMigrations().finally(() => {
      pendingMigration = null;
    });
  }
  await pendingMigration;
}

/**
 * Ensures SBOM and governance schema v001-v022 are applied before DB operations.
 * Warm isolates avoid repeated migrationRunner.list() queries once verified, while every cold
 * isolate checks persistent __migrations state and serializes pending DDL via an atomic KVS entity lease.
 */
export async function ensureSbomSchemaReady(): Promise<void> {
  if (sbomSchemaVerifiedInIsolate) {
    return;
  }
  await ensureSchema();
}

export async function ensureVulnerabilitySchemaReady(): Promise<void> {
  await ensureSbomSchemaReady();
}

export function resetSchemaReadinessCacheForTest(): void {
  sbomSchemaVerifiedInIsolate = false;
  pendingMigration = null;
}
