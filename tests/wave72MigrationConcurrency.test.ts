import test, { mock } from 'node:test';
import assert from 'node:assert/strict';
import api from '@forge/api';
import { kvs } from '@forge/kvs';
import { ForgeSQLAPIError, sql } from '@forge/sql';
import { ingestCycloneDxSbom } from '../src/services/sbomIngestService';
import {
  ensureSchema,
  resetSchemaReadinessCacheForTest,
  SbomSchemaMigrationError,
} from '../src/storage/schema';
import { listProjectAdvisories, listProjectPackageFindings } from '../src/storage/repository';

interface TtlEntityEntry {
  value: unknown;
  expiresAtMs?: number;
}

class Wave72MockHarness {
  migrationsTableCreated = false;
  migrations: Array<{ id: number; name: string; migratedAt: Date }> = [];
  nextMigrationId = 1;
  executedDdls: string[] = [];
  checkpointInserts: string[] = [];
  createdTables = new Set<string>();
  addedColumns = new Set<string>();
  indexes = new Set<string>();
  serialMaxLen = 255;

  entityStore = new Map<string, TtlEntityEntry>();
  lazyTtlSweep = false;
  beforeTransactSetHook?: (scopedKey: string) => Promise<void> | void;
  kvsOps = {
    entityGet: 0,
    entitySet: 0,
    entityDelete: 0,
    transactSet: 0,
    transactSetRejected: 0,
    transactDelete: 0,
    transactDeleteRejected: 0,
    plainDelete: 0,
  };

  simulatedNowMs = 1_700_000_000_000;
  failCheckpointOn: string | null = null;
  crashWorkerAfterDdlName: string | null = null;
  beforeDdlHook?: (ddl: string, stepIndex: number) => Promise<void> | void;
  afterDdlHook?: (ddl: string, stepIndex: number) => Promise<void> | void;
  private ddlSeq = 0;

  private sbomDocs = new Map<string, Record<string, unknown>>();
  private lots = new Map<string, Record<string, unknown>>();
  private identities = new Map<string, Record<string, unknown>>();
  private suppliers = new Map<string, Record<string, unknown>>();
  private sbomComponents = new Map<string, Record<string, unknown>>();
  private advisories = new Map<string, Record<string, unknown>>();
  private findings = new Map<string, Record<string, unknown>>();
  private observations = new Map<string, Record<string, unknown>>();

  private makeSqlError(message: string, code: string, errno: number): Error {
    return new ForgeSQLAPIError(
      { status: 400, statusText: 'Bad Request', traceId: 'trace-w72' },
      {
        code: 'SQL_EXECUTION_ERROR',
        message: 'SQL error',
        context: { debug: { code, errno, message } },
      },
    );
  }

  private toTtlMs(ttl?: { value: number; unit: string }): number | undefined {
    if (!ttl) return undefined;
    if (ttl.unit === 'SECONDS') return ttl.value * 1000;
    if (ttl.unit === 'MINUTES') return ttl.value * 60_000;
    if (ttl.unit === 'HOURS') return ttl.value * 3_600_000;
    if (ttl.unit === 'DAYS') return ttl.value * 86_400_000;
    return undefined;
  }

  private getLiveEntry(scopedKey: string): TtlEntityEntry | undefined {
    const entry = this.entityStore.get(scopedKey);
    if (!entry) return undefined;
    if (!this.lazyTtlSweep && entry.expiresAtMs !== undefined && this.simulatedNowMs >= entry.expiresAtMs) {
      this.entityStore.delete(scopedKey);
      return undefined;
    }
    return entry;
  }

  seedUpTo(versionPrefixList: readonly string[]): void {
    this.migrationsTableCreated = true;
    for (const name of versionPrefixList) {
      this.migrations.push({ id: this.nextMigrationId++, name, migratedAt: new Date(this.simulatedNowMs) });
      if (name === 'v001_suppliers_and_lots') this.createdTables.add('rt_suppliers');
      if (name === 'v002_component_lots') this.createdTables.add('rt_component_lots');
      if (name === 'v003_assemblies_and_edges') this.createdTables.add('rt_assemblies');
      if (name === 'v004_edges_artifacts_audit') this.createdTables.add('rt_lot_edges');
      if (name === 'v005_linked_artifacts') this.createdTables.add('rt_linked_artifacts');
      if (name === 'v006_audit_events') this.createdTables.add('rt_audit_events');
      if (name === 'v007_supplier_capacity') this.addedColumns.add('rt_suppliers.max_weekly_capacity_units');
      if (name === 'v009_project_scope_lots') this.addedColumns.add('rt_component_lots.project_key');
      if (name === 'v010_project_scope_assemblies') this.addedColumns.add('rt_assemblies.project_key');
      if (name === 'v011_project_scope_edges') this.addedColumns.add('rt_lot_edges.project_key');
      if (name === 'v012_project_scope_artifacts') this.addedColumns.add('rt_linked_artifacts.project_key');
      if (name === 'v013_project_scope_audit') this.addedColumns.add('rt_audit_events.project_key');
      if (name === 'v014_project_scope_suppliers') this.addedColumns.add('rt_suppliers.project_key');
      if (name === 'v015_package_identities') this.createdTables.add('rt_package_identities');
      if (name === 'v016_sbom_documents') {
        this.createdTables.add('rt_sbom_documents');
        this.indexes.add('idx_rt_sbom_doc_proj_serial');
      }
      if (name === 'v017_sbom_components') this.createdTables.add('rt_sbom_components');
      if (name === 'v018_edge_evidence') this.createdTables.add('rt_edge_evidence');
      if (name === 'v019_sbom_serial_unique') this.indexes.add('uq_rt_sbom_doc_proj_serial');
      if (name === 'v019b_sbom_serial_column') this.serialMaxLen = 150;
      if (name === 'v019c_sbom_serial_drop_legacy_idx') this.indexes.delete('idx_rt_sbom_doc_proj_serial');
      if (name === 'v020_advisories') this.createdTables.add('rt_advisories');
      if (name === 'v021_package_findings') this.createdTables.add('rt_package_findings');
      if (name === 'v022_finding_observations') this.createdTables.add('rt_finding_observations');
    }
  }

  installMocks(): { restore: () => void } {
    const nowMock = mock.method(Date, 'now', () => this.simulatedNowMs);
    const ddlMock = mock.method(sql, 'executeDDL', (s: string) => this.executeDDL(s));
    const prepMock = mock.method(sql, 'prepare', (s: string) => this.prepare(s));
    const entityMock = mock.method(kvs, 'entity', (entityName: string) => ({
      get: async (key: string) => {
        this.kvsOps.entityGet += 1;
        return this.getLiveEntry(`${entityName}:${key}`)?.value;
      },
      set: async (
        key: string,
        value: unknown,
        opts?: { keyPolicy?: string; ttl?: { value: number; unit: string } },
      ) => {
        this.kvsOps.entitySet += 1;
        const scopedKey = `${entityName}:${key}`;
        const existing = this.getLiveEntry(scopedKey);
        if (opts?.keyPolicy === 'FAIL_IF_EXISTS' && existing) {
          const err = new Error('Key already exists (FAIL_IF_EXISTS)') as Error & {
            code: string;
            responseDetails: { status: number };
          };
          err.code = 'KEY_ALREADY_EXISTS';
          err.responseDetails = { status: 409 };
          throw err;
        }
        const ttlMs = this.toTtlMs(opts?.ttl);
        this.entityStore.set(scopedKey, {
          value,
          expiresAtMs: ttlMs !== undefined ? this.simulatedNowMs + ttlMs : undefined,
        });
      },
      delete: async (key: string) => {
        this.kvsOps.entityDelete += 1;
        this.entityStore.delete(`${entityName}:${key}`);
      },
    }));

    const transactMock = mock.method(kvs, 'transact', () => {
      const checksAndMutations: Array<() => Promise<void> | void> = [];
      const builder = {
        set: (
          key: string,
          value: unknown,
          entity?: {
            entityName: string;
            conditions?: { filters(): Array<{ property: string; condition: string; values: unknown[] }> };
          },
          opts?: { ttl?: { value: number; unit: string } },
        ) => {
          checksAndMutations.push(async () => {
            this.kvsOps.transactSet += 1;
            const scopedKey = entity ? `${entity.entityName}:${key}` : key;
            if (this.beforeTransactSetHook) {
              await this.beforeTransactSetHook(scopedKey);
            }
            const cur = this.getLiveEntry(scopedKey);
            if (entity?.conditions) {
              const record = (cur?.value ?? undefined) as Record<string, unknown> | undefined;
              for (const f of entity.conditions.filters()) {
                if (!record || f.condition !== 'EQUAL_TO' || record[f.property] !== f.values[0]) {
                  this.kvsOps.transactSetRejected += 1;
                  const err = new Error('TRANSACTION_CONDITION_FAILED') as Error & {
                    code: string;
                    responseDetails: { status: number };
                  };
                  err.code = 'CONDITION_FAILED';
                  err.responseDetails = { status: 409 };
                  throw err;
                }
              }
            }
            const ttlMs = this.toTtlMs(opts?.ttl);
            this.entityStore.set(scopedKey, {
              value,
              expiresAtMs: ttlMs !== undefined ? this.simulatedNowMs + ttlMs : undefined,
            });
          });
          return builder;
        },
        delete: (
          key: string,
          entity?: {
            entityName: string;
            conditions?: { filters(): Array<{ property: string; condition: string; values: unknown[] }> };
          },
        ) => {
          checksAndMutations.push(() => {
            this.kvsOps.transactDelete += 1;
            const scopedKey = entity ? `${entity.entityName}:${key}` : key;
            const cur = this.getLiveEntry(scopedKey);
            if (entity?.conditions) {
              const record = (cur?.value ?? undefined) as Record<string, unknown> | undefined;
              for (const f of entity.conditions.filters()) {
                if (!record || f.condition !== 'EQUAL_TO' || record[f.property] !== f.values[0]) {
                  this.kvsOps.transactDeleteRejected += 1;
                  const err = new Error('TRANSACTION_CONDITION_FAILED') as Error & {
                    code: string;
                    responseDetails: { status: number };
                  };
                  err.code = 'CONDITION_FAILED';
                  err.responseDetails = { status: 409 };
                  throw err;
                }
              }
            }
            this.entityStore.delete(scopedKey);
          });
          return builder;
        },
        execute: async () => {
          for (const op of checksAndMutations) {
            await op();
          }
        },
      };
      return builder;
    });

    const plainDeleteMock = mock.method(kvs, 'delete', async () => {
      this.kvsOps.plainDelete += 1;
      throw new Error('Unconditional plain kvs.delete() must never be called for lease release');
    });

    return {
      restore: () => {
        nowMock.mock.restore();
        ddlMock.mock.restore();
        prepMock.mock.restore();
        entityMock.mock.restore();
        transactMock.mock.restore();
        plainDeleteMock.mock.restore();
      },
    };
  }

  async executeDDL(statement: string): Promise<{ rows: unknown[] }> {
    const q = statement.replace(/\s+/g, ' ').trim();
    if (q.startsWith('CREATE TABLE IF NOT EXISTS __migrations')) {
      this.migrationsTableCreated = true;
      return { rows: [] };
    }
    if (q === 'SELECT id, name, migratedAt FROM __migrations;') {
      if (!this.migrationsTableCreated) {
        throw this.makeSqlError("Table '__migrations' doesn't exist", 'ER_NO_SUCH_TABLE', 1146);
      }
      return { rows: [...this.migrations] };
    }

    const stepIndex = this.ddlSeq++;
    if (this.beforeDdlHook) {
      await this.beforeDdlHook(q, stepIndex);
    }

    this.executedDdls.push(q);

    const createMatch = /^CREATE TABLE IF NOT EXISTS (\w+)/.exec(q);
    if (createMatch) {
      const tbl = createMatch[1];
      this.createdTables.add(tbl);
      if (tbl === 'rt_sbom_documents') {
        this.indexes.add('idx_rt_sbom_doc_proj_serial');
      }
      if (this.crashWorkerAfterDdlName && q.includes(this.crashWorkerAfterDdlName)) {
        this.crashWorkerAfterDdlName = null;
        throw new Error(`Simulated worker termination right after DDL for ${tbl}`);
      }
      if (this.afterDdlHook) {
        await this.afterDdlHook(q, stepIndex);
      }
      return { rows: [] };
    }

    const addColMatch = /^ALTER TABLE (\w+) ADD COLUMN (\w+)/.exec(q);
    if (addColMatch) {
      const colKey = `${addColMatch[1]}.${addColMatch[2]}`;
      if (this.addedColumns.has(colKey)) {
        throw this.makeSqlError(`Duplicate column name '${addColMatch[2]}'`, 'ER_DUP_FIELDNAME', 1060);
      }
      this.addedColumns.add(colKey);
      if (this.crashWorkerAfterDdlName && q.includes(this.crashWorkerAfterDdlName)) {
        this.crashWorkerAfterDdlName = null;
        throw new Error(`Simulated worker termination right after ADD COLUMN ${colKey}`);
      }
      return { rows: [] };
    }

    if (q.startsWith('ALTER TABLE rt_component_lots MODIFY COLUMN unit_cost_usd')) {
      return { rows: [] };
    }

    if (q.includes('ADD UNIQUE KEY uq_rt_sbom_doc_proj_serial')) {
      if (this.indexes.has('uq_rt_sbom_doc_proj_serial')) {
        throw this.makeSqlError("Duplicate key name 'uq_rt_sbom_doc_proj_serial'", 'ER_DUP_KEYNAME', 1061);
      }
      this.indexes.add('uq_rt_sbom_doc_proj_serial');
      if (this.crashWorkerAfterDdlName === 'v019_sbom_serial_unique') {
        this.crashWorkerAfterDdlName = null;
        throw new Error('Simulated worker termination after v019_sbom_serial_unique DDL');
      }
      return { rows: [] };
    }

    if (q.includes('MODIFY COLUMN serial_number VARCHAR(150)')) {
      this.serialMaxLen = 150;
      return { rows: [] };
    }

    if (q.includes('DROP INDEX idx_rt_sbom_doc_proj_serial')) {
      if (!this.indexes.has('idx_rt_sbom_doc_proj_serial')) {
        throw this.makeSqlError("index idx_rt_sbom_doc_proj_serial doesn't exist", 'ER_CANT_DROP_FIELD_OR_KEY', 1091);
      }
      this.indexes.delete('idx_rt_sbom_doc_proj_serial');
      return { rows: [] };
    }

    return { rows: [] };
  }

  prepare(statement: string) {
    const query = statement.replace(/\s+/g, ' ').trim();
    let params: unknown[] = [];
    const handle = {
      bindParams: (...args: unknown[]) => {
        params = args;
        return handle;
      },
      execute: async (): Promise<{ rows: unknown }> => {
        if (query.startsWith('INSERT INTO __migrations')) {
          const name = String(params[0]);
          if (this.failCheckpointOn === name) {
            this.failCheckpointOn = null;
            throw new Error(`Simulated checkpoint write failure for ${name}`);
          }
          this.checkpointInserts.push(name);
          this.migrations.push({
            id: this.nextMigrationId++,
            name,
            migratedAt: new Date(this.simulatedNowMs),
          });
          return { rows: [] };
        }
        if (query.includes('FROM rt_sbom_documents WHERE serial_number IS NOT NULL')) {
          return { rows: [] };
        }
        if (query.includes('FROM rt_sbom_documents WHERE project_key = ? AND payload_sha256 = ?')) {
          const [scope, sha] = params.map(String);
          const found = Array.from(this.sbomDocs.values()).find(
            (r) => r.project_key === scope && r.payload_sha256 === sha,
          );
          return { rows: found ? [found] : [] };
        }
        if (query.includes('FROM rt_sbom_documents WHERE project_key = ? AND serial_number = ? AND bom_version = ?')) {
          const [scope, serial, ver] = params;
          const found = Array.from(this.sbomDocs.values()).find(
            (r) =>
              r.project_key === String(scope) &&
              r.serial_number === String(serial) &&
              Number(r.bom_version) === Number(ver),
          );
          return { rows: found ? [found] : [] };
        }
        if (query.startsWith('INSERT INTO rt_sbom_documents')) {
          const [id, project_key, spec_version, serial_number, bom_version, payload_sha256, component_count, edge_count, ingested_by, created_at, updated_at] = params;
          this.sbomDocs.set(String(id), {
            id: String(id),
            project_key,
            bom_format: 'CycloneDX',
            spec_version,
            serial_number,
            bom_version,
            payload_sha256,
            lifecycle_state: 'RECEIVED',
            component_count,
            edge_count,
            error_summary: null,
            ingested_by,
            created_at,
            updated_at,
          });
          return { rows: [] };
        }
        if (query.includes('FROM rt_sbom_documents WHERE id = ? AND project_key = ?')) {
          const [id, scope] = params.map(String);
          const found = this.sbomDocs.get(id);
          return { rows: found && found.project_key === scope ? [found] : [] };
        }
        if (query.startsWith('UPDATE rt_sbom_documents SET lifecycle_state = ?')) {
          const [lifecycle_state, component_count, edge_count, error_summary, updated_at, id, scope] = params;
          const found = this.sbomDocs.get(String(id));
          if (!found || found.project_key !== String(scope)) {
            return { rows: { affectedRows: 0, info: 'Rows matched: 0  Changed: 0' } };
          }
          Object.assign(found, { lifecycle_state, component_count, edge_count, error_summary, updated_at });
          return { rows: { affectedRows: 1, info: 'Rows matched: 1  Changed: 1' } };
        }
        if (query.startsWith('SELECT project_key FROM rt_suppliers WHERE id = ?')) {
          const r = this.suppliers.get(String(params[0]));
          return { rows: r ? [{ project_key: r.project_key }] : [] };
        }
        if (query.startsWith('INSERT INTO rt_suppliers')) {
          const [id, name, tier, region, risk_rating, backup_supplier_id, max_weekly_capacity_units, project_key] = params;
          this.suppliers.set(String(id), {
            id: String(id),
            name,
            tier,
            region,
            risk_rating,
            backup_supplier_id,
            max_weekly_capacity_units,
            project_key,
          });
          return { rows: [] };
        }
        if (query.startsWith('SELECT lot_id, project_key')) {
          const [scope, sha] = params.map(String);
          const found = Array.from(this.identities.values()).find(
            (r) => r.project_key === scope && r.artifact_key_sha256 === sha,
          );
          return { rows: found ? [found] : [] };
        }
        if (query.includes('FROM rt_package_identities WHERE lot_id = ?')) {
          const found = this.identities.get(String(params[0]));
          return { rows: found ? [found] : [] };
        }
        if (query.startsWith('SELECT id, lot_code')) {
          const [id, scope] = params.map(String);
          const r = this.lots.get(id);
          return { rows: r && r.project_key === scope ? [r] : [] };
        }
        if (query.startsWith('SELECT project_key FROM rt_component_lots WHERE id = ?')) {
          const r = this.lots.get(String(params[0]));
          return { rows: r ? [{ project_key: r.project_key }] : [] };
        }
        if (query.startsWith('INSERT INTO rt_component_lots')) {
          const [id, lot_code, part_number, part_name, supplier_id, firmware_version, status, unit_count, unit_cost_usd, project_key] = params;
          this.lots.set(String(id), {
            id: String(id),
            lot_code,
            part_number,
            part_name,
            supplier_id,
            firmware_version,
            status,
            unit_count,
            unit_cost_usd,
            project_key,
          });
          return { rows: [] };
        }
        if (query.startsWith('INSERT INTO rt_package_identities')) {
          const [
            lot_id, project_key, identity_kind, artifact_key_sha256, canonical_artifact_identity,
            canonical_purl, raw_purl, ecosystem, namespace, package_name, version_string,
            registry_origin, registry_trust, digest_alg, digest_hex, qualifiers_json, registry_alias,
          ] = params;
          this.identities.set(String(lot_id), {
            lot_id, project_key, identity_kind, artifact_key_sha256, canonical_artifact_identity,
            canonical_purl, raw_purl, ecosystem, namespace, package_name, version_string,
            registry_origin, registry_trust, digest_alg, digest_hex, qualifiers_json, registry_alias,
          });
          return { rows: [] };
        }
        if (query.startsWith('SELECT membership_key, project_key, sbom_id, lot_id FROM rt_sbom_components')) {
          return { rows: [] };
        }
        if (query.startsWith('INSERT INTO rt_sbom_components')) {
          for (let i = 0; i < params.length; i += 8) {
            const [membership_key, project_key, sbom_id, lot_id, bom_ref, component_role, component_type, raw_purl] = params.slice(i, i + 8);
            this.sbomComponents.set(String(membership_key), {
              membership_key, project_key, sbom_id, lot_id, bom_ref, component_role, component_type, raw_purl,
            });
          }
          return { rows: [] };
        }
        if (query.startsWith('SELECT id, project_key FROM rt_advisories WHERE project_key = ?')) {
          const [scope, primaryId] = params.map(String);
          const found = Array.from(this.advisories.values()).find(
            (r) => r.project_key === scope && r.primary_id === primaryId,
          );
          return { rows: found ? [{ id: found.id, project_key: found.project_key }] : [] };
        }
        if (query.includes('FROM rt_advisories WHERE id = ? AND project_key = ?')) {
          const [id, scope] = params.map(String);
          const r = this.advisories.get(id);
          return { rows: r && r.project_key === scope ? [r] : [] };
        }
        if (query.includes('FROM rt_advisories WHERE project_key = ?')) {
          const scope = String(params[0]);
          return { rows: Array.from(this.advisories.values()).filter((r) => r.project_key === scope) };
        }
        if (query.startsWith('INSERT INTO rt_advisories')) {
          const [
            id, project_key, advisory_key_sha256, source_name, primary_id, source_url, aliases_json,
            primary_severity, cvss_version, cvss_score, cvss_vector, ratings_json, cwes_json,
            summary, description, references_json, recommendation_text, published_at, updated_at, ingested_updated_at,
          ] = params;
          this.advisories.set(String(id), {
            id, project_key, advisory_key_sha256, source_name, primary_id, source_url, aliases_json,
            primary_severity, cvss_version, cvss_score, cvss_vector, ratings_json, cwes_json,
            summary, description, references_json, recommendation_text, published_at, updated_at, ingested_updated_at,
          });
          return { rows: [] };
        }
        if (query.includes('FROM rt_package_findings WHERE id = ? AND project_key = ?')) {
          const [id, scope] = params.map(String);
          const r = this.findings.get(id);
          return { rows: r && r.project_key === scope ? [r] : [] };
        }
        if (query.includes('FROM rt_package_findings WHERE project_key = ?')) {
          const scope = String(params[0]);
          return { rows: Array.from(this.findings.values()).filter((r) => r.project_key === scope) };
        }
        if (query.startsWith('INSERT INTO rt_package_findings')) {
          const [
            id, project_key, lot_id, advisory_id, applicability_status, match_confidence,
            evidence_source, analysis_state, analysis_justification, analysis_detail,
            affected_range_raw, fixed_version, fix_provenance, recommended_upgrade,
            source_sbom_id, created_by, updated_by, created_at, updated_at,
          ] = params;
          this.findings.set(String(id), {
            id, project_key, lot_id, advisory_id, applicability_status, match_confidence,
            evidence_source, analysis_state, analysis_justification, analysis_detail,
            affected_range_raw, fixed_version, fix_provenance, recommended_upgrade,
            source_sbom_id, created_by, updated_by, created_at, updated_at,
          });
          return { rows: [] };
        }
        if (query.startsWith('SELECT observation_key')) {
          return { rows: [] };
        }
        if (query.startsWith('INSERT INTO rt_finding_observations')) {
          for (let i = 0; i < params.length; i += 13) {
            const [observation_key, project_key, finding_id, sbom_id, lot_id, advisory_id] = params.slice(i, i + 13);
            this.observations.set(String(observation_key), {
              observation_key, project_key, finding_id, sbom_id, lot_id, advisory_id,
            });
          }
          return { rows: [] };
        }
        return { rows: [] };
      },
    };
    return handle;
  }
}

const ALL_24_STEPS = [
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

test('Wave 7.2 (Tests 1 & 7): Two independent cold isolates running v001-v022 simultaneously serialize cleanly with zero duplicate DDL/checkpoints and zero plain deletes', async (t) => {
  resetSchemaReadinessCacheForTest();
  const h = new Wave72MockHarness();
  const mocks = h.installMocks();
  t.after(() => {
    resetSchemaReadinessCacheForTest();
    mocks.restore();
  });

  let releaseV001!: () => void;
  let reachedV001!: () => void;
  const v001Started = new Promise<void>((r) => {
    reachedV001 = r;
  });
  const v001Gate = new Promise<void>((r) => {
    releaseV001 = r;
  });

  h.beforeDdlHook = async (ddl) => {
    if (ddl.includes('CREATE TABLE IF NOT EXISTS rt_suppliers')) {
      reachedV001();
      await v001Gate;
    }
  };

  // Isolate A begins cold migration
  const isolateAPromise = ensureSchema();
  await v001Started;

  // Reset isolate-local pendingMigration cache so Isolate B runs a completely independent cold invocation
  resetSchemaReadinessCacheForTest();
  const isolateBPromise = ensureSchema();

  setTimeout(() => releaseV001(), 20);
  await Promise.all([isolateAPromise, isolateBPromise]);

  // Exactly 24 checkpoints inserted, zero duplicate checkpoints, zero duplicate DDLs
  assert.equal(h.checkpointInserts.length, 24);
  assert.equal(new Set(h.checkpointInserts).size, 24);
  assert.equal(h.executedDdls.length, 24);
  assert.equal(h.kvsOps.plainDelete, 0);
  assert.equal(h.kvsOps.transactDelete, 1);

  // Subsequent cold isolate check sees v001-v022 already applied and makes ZERO KVS calls
  const kvsBefore = { ...h.kvsOps };
  resetSchemaReadinessCacheForTest();
  await ensureSchema();
  assert.deepEqual(h.kvsOps, kvsBefore);
});

test('Wave 7.2 (Test 8): Concurrent v020-v022 cold upgrade executes DDL once and writes zero duplicate __migrations checkpoints', async (t) => {
  resetSchemaReadinessCacheForTest();
  const h = new Wave72MockHarness();
  h.seedUpTo(ALL_24_STEPS.slice(0, 21)); // v001 through v019c already applied
  const mocks = h.installMocks();
  t.after(() => {
    resetSchemaReadinessCacheForTest();
    mocks.restore();
  });

  let releaseV020!: () => void;
  let enteredV020!: () => void;
  const v020Entered = new Promise<void>((r) => {
    enteredV020 = r;
  });
  const v020Gate = new Promise<void>((r) => {
    releaseV020 = r;
  });

  h.beforeDdlHook = async (ddl) => {
    if (ddl.includes('CREATE TABLE IF NOT EXISTS rt_advisories')) {
      enteredV020();
      await v020Gate;
    }
  };

  const isolateA = ensureSchema();
  await v020Entered;

  resetSchemaReadinessCacheForTest();
  const isolateB = ensureSchema();

  setTimeout(() => releaseV020(), 20);
  await Promise.all([isolateA, isolateB]);

  assert.deepEqual(h.checkpointInserts, [
    'v020_advisories',
    'v021_package_findings',
    'v022_finding_observations',
  ]);
  assert.equal(h.executedDdls.length, 3);
  assert.equal(h.migrations.filter((m) => m.name === 'v020_advisories').length, 1);
  assert.equal(h.migrations.filter((m) => m.name === 'v021_package_findings').length, 1);
  assert.equal(h.migrations.filter((m) => m.name === 'v022_finding_observations').length, 1);
});

test('Wave 7.2 (Tests 2, 3 & 4): Lease expiry aborts Worker A before next DDL/checkpoint, Worker B acquires new lease, and Worker A cannot delete Worker B lease', async (t) => {
  resetSchemaReadinessCacheForTest();
  const h = new Wave72MockHarness();
  h.seedUpTo(ALL_24_STEPS.slice(0, 21)); // v020, v021, v022 pending
  const mocks = h.installMocks();
  t.after(() => {
    resetSchemaReadinessCacheForTest();
    mocks.restore();
  });

  let workerBTakeoverDone = false;
  h.beforeDdlHook = async (ddl) => {
    if (ddl.includes('CREATE TABLE IF NOT EXISTS rt_advisories') && !workerBTakeoverDone) {
      workerBTakeoverDone = true;
      // Worker A stalls across its 60s TTL while v020 DDL is executing
      h.simulatedNowMs += 65_000;

      // Worker B starts in another isolate after TTL expired, acquires the lease, and stays active mid-DDL
      const leaseBeforeB = h.entityStore.get('migration-lease:schema:migration:global:lease');
      assert.ok(leaseBeforeB, 'Worker A lease record existed prior to TTL sweep');
    }
  };

  // Scenario Part A: Worker A aborts cleanly before inserting checkpoint or dispatching v021 DDL after TTL expiry
  await assert.rejects(
    () => ensureSchema(),
    (err: unknown) =>
      err instanceof SbomSchemaMigrationError && err.message.includes('lease expired'),
  );
  assert.equal(h.executedDdls.length, 1, 'Worker A must NOT dispatch v021/v022 after TTL expiry');
  assert.equal(h.checkpointInserts.length, 0, 'Worker A must NOT write checkpoint after TTL expiry');

  // Scenario Part B: Even if Worker B acquires ownership while Worker A is skewed/paused, Worker A's transact().delete rejects ownership mismatch
  resetSchemaReadinessCacheForTest();
  const h2 = new Wave72MockHarness();
  h2.seedUpTo(ALL_24_STEPS.slice(0, 21));
  mocks.restore();
  const mocks2 = h2.installMocks();
  t.after(() => {
    resetSchemaReadinessCacheForTest();
    mocks2.restore();
  });

  h2.beforeDdlHook = async (ddl) => {
    if (ddl.includes('CREATE TABLE IF NOT EXISTS rt_advisories')) {
      // Simulate KVS TTL expiring and Worker B taking ownership on server WHILE Worker A's local clock was skewed by 30s
      h2.entityStore.set('migration-lease:schema:migration:global:lease', {
        value: {
          owner: 'worker-b-active-owner',
          acquiredAt: new Date(h2.simulatedNowMs + 61_000).toISOString(),
          expiresAtIso: new Date(h2.simulatedNowMs + 121_000).toISOString(),
        },
        expiresAtMs: h2.simulatedNowMs + 121_000,
      });
      // Advance Worker A's local clock by 50s (within 15s safety margin -> triggers owner-conditional transact().set renewal)
      h2.simulatedNowMs += 50_000;
    }
  };

  await assert.rejects(
    () => ensureSchema(),
    (err: unknown) =>
      err instanceof SbomSchemaMigrationError &&
      err.message.includes('lease ownership check/renewal failed'),
  );

  // Worker B's lease MUST still be owned by 'worker-b-active-owner' even after Worker A's finally ran
  const survivingLease = h2.entityStore.get('migration-lease:schema:migration:global:lease');
  assert.ok(survivingLease, 'Worker B lease must survive Worker A failure/release');
  assert.equal((survivingLease.value as { owner: string }).owner, 'worker-b-active-owner');
  assert.equal(h2.kvsOps.plainDelete, 0);

  // Scenario Part C: Worker B (valid active owner near safety margin) CAN atomically renew via transact().set and finish cleanly!
  resetSchemaReadinessCacheForTest();
  h2.entityStore.delete('migration-lease:schema:migration:global:lease');
  let renewedOnce = false;
  h2.beforeDdlHook = async (ddl) => {
    if (ddl.includes('CREATE TABLE IF NOT EXISTS rt_advisories') && !renewedOnce) {
      renewedOnce = true;
      // Advance 50s (10s remaining < 15s safety margin) while Worker B still owns the lease
      h2.simulatedNowMs += 50_000;
    }
  };
  await ensureSchema();
  assert.ok(h2.kvsOps.transactSet >= 1, 'Valid owner near safety margin should renew via atomic transact().set');
  assert.deepEqual(h2.checkpointInserts, [
    'v020_advisories',
    'v021_package_findings',
    'v022_finding_observations',
  ]);
  assert.equal(h2.entityStore.get('migration-lease:schema:migration:global:lease'), undefined);
});

test('Wave 7.2 (Tests 5, 6 & 9): Crash/termination after ADD COLUMN or DDL before checkpoint recovers cleanly on retry without duplicate checkpoints or v019 regression', async (t) => {
  resetSchemaReadinessCacheForTest();
  const h = new Wave72MockHarness();
  h.seedUpTo(ALL_24_STEPS.slice(0, 6)); // v001-v006 applied, v007+ pending
  // Pre-seed v019a legacy alias already applied scenarios later -> tested separately below
  const mocks = h.installMocks();
  t.after(() => {
    resetSchemaReadinessCacheForTest();
    mocks.restore();
  });

  // Worker 1 crashes right after ADD COLUMN max_weekly_capacity_units (v007) before checkpoint insert
  h.crashWorkerAfterDdlName = 'max_weekly_capacity_units';
  await assert.rejects(() => ensureSchema(), /Simulated worker termination right after ADD COLUMN/);
  assert.ok(h.addedColumns.has('rt_suppliers.max_weekly_capacity_units'));
  assert.ok(!h.migrations.some((m) => m.name === 'v007_supplier_capacity'));
  assert.equal(h.entityStore.get('migration-lease:schema:migration:global:lease'), undefined, 'Clean lease release on error');

  // Worker 2 fails checkpoint write on v019_sbom_serial_unique after v007 recovers ER_DUP_FIELDNAME (1060)
  h.failCheckpointOn = 'v019_sbom_serial_unique';
  await assert.rejects(() => ensureSchema(), /Simulated checkpoint write failure for v019_sbom_serial_unique/);
  assert.ok(h.migrations.some((m) => m.name === 'v007_supplier_capacity'));
  assert.ok(h.indexes.has('uq_rt_sbom_doc_proj_serial'));
  assert.ok(!h.migrations.some((m) => m.name === 'v019_sbom_serial_unique'));

  // Worker 3 retries: recovers v019 via ER_DUP_KEYNAME (1061) and finishes v019b, v019c, v020-v022
  await ensureSchema();
  assert.equal(h.migrations.length, 24);
  assert.equal(new Set(h.migrations.map((m) => m.name)).size, 24);
  assert.equal(h.serialMaxLen, 150);
  assert.ok(!h.indexes.has('idx_rt_sbom_doc_proj_serial'));

  // Regression check: legacy v019a_sbom_serial_column alias skips v019b cleanly
  resetSchemaReadinessCacheForTest();
  const hAlias = new Wave72MockHarness();
  hAlias.seedUpTo([
    ...ALL_24_STEPS.slice(0, 19), // v001..v019_sbom_serial_unique
    'v019a_sbom_serial_column',
    'v019c_sbom_serial_drop_legacy_idx',
    'v020_advisories',
    'v021_package_findings',
    'v022_finding_observations',
  ]);
  mocks.restore();
  const mocksAlias = hAlias.installMocks();
  t.after(() => {
    resetSchemaReadinessCacheForTest();
    mocksAlias.restore();
  });
  await ensureSchema();
  assert.equal(hAlias.executedDdls.length, 0);
  assert.equal(hAlias.kvsOps.entitySet, 0);
});

test('Wave 7.2 (Test 10): Tenant isolation and CycloneDX + vulnerability persistence behave cleanly after hardened v001-v022 convergence', async (t) => {
  resetSchemaReadinessCacheForTest();
  const h = new Wave72MockHarness();
  const mocks = h.installMocks();
  const jiraMock = mock.method(api, 'asUser', () => ({
    requestJira: async () =>
      new Response(JSON.stringify({ permissions: { EDIT_ISSUES: { havePermission: true }, BROWSE_PROJECTS: { havePermission: true } } }), {
        status: 200,
      }),
  }));
  t.after(() => {
    resetSchemaReadinessCacheForTest();
    jiraMock.mock.restore();
    mocks.restore();
  });

  const bomPayload = JSON.stringify({
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    serialNumber: 'urn:uuid:w72-tenant-iso-1',
    version: 1,
    components: [
      {
        type: 'library',
        'bom-ref': 'pkg-lodash',
        name: 'lodash',
        version: '4.17.20',
        purl: 'pkg:npm/lodash@4.17.20',
      },
    ],
    dependencies: [{ ref: 'pkg-lodash', dependsOn: [] }],
    vulnerabilities: [
      {
        id: 'CVE-2021-23337',
        source: { name: 'NVD' },
        ratings: [{ method: 'CVSSv31', score: 7.2, severity: 'high' }],
        affects: [{ ref: 'pkg-lodash', versions: [{ version: '4.17.20', status: 'affected' }] }],
      },
    ],
  });

  // Cold start on fresh DB via ingestCycloneDxSbom triggers full v001-v022 migration cleanly
  const resA = await ingestCycloneDxSbom({
    projectKey: 'SHARED_PREFIX_PROJ_A',
    actorId: 'acc-alpha',
    rawBody: bomPayload,
  });
  assert.equal(resA.status, 'INGESTED');

  const resB = await ingestCycloneDxSbom({
    projectKey: 'SHARED_PREFIX_PROJ_B',
    actorId: 'acc-beta',
    rawBody: bomPayload,
  });
  assert.equal(resB.status, 'INGESTED');

  const advA = await listProjectAdvisories('SHARED_PREFIX_PROJ_A');
  const advB = await listProjectAdvisories('SHARED_PREFIX_PROJ_B');
  assert.equal(advA.length, 1);
  assert.equal(advB.length, 1);
  assert.notEqual(advA[0].id, advB[0].id);

  const findA = await listProjectPackageFindings('SHARED_PREFIX_PROJ_A');
  const findB = await listProjectPackageFindings('SHARED_PREFIX_PROJ_B');
  assert.equal(findA.length, 1);
  assert.equal(findB.length, 1);
  assert.notEqual(findA[0].id, findB[0].id);
});

test('Wave 7.2B (Gap 1): Stale-owner kvs.transact().delete() executes while local lease is unexpired, rejects condition mismatch, and preserves Worker B lease', async (t) => {
  resetSchemaReadinessCacheForTest();
  const h = new Wave72MockHarness();
  h.seedUpTo(ALL_24_STEPS.slice(0, 23)); // Only v022_finding_observations pending
  const mocks = h.installMocks();
  t.after(() => {
    resetSchemaReadinessCacheForTest();
    mocks.restore();
  });

  h.beforeDdlHook = async (ddl) => {
    if (ddl.includes('CREATE TABLE IF NOT EXISTS rt_finding_observations')) {
      // Do NOT advance simulatedNowMs: Worker A's local clock still sees remainingMs = 60_000 (> 15s margin)
      // and state.leaseLost = false, while server KVS lease now belongs to Worker B.
      const leaseBeforeSwap = h.entityStore.get('migration-lease:schema:migration:global:lease');
      assert.ok(leaseBeforeSwap, 'Worker A must have acquired the lease prior to swap');
      h.entityStore.set('migration-lease:schema:migration:global:lease', {
        value: {
          owner: 'worker-b-active-owner',
          acquiredAt: new Date(h.simulatedNowMs).toISOString(),
          expiresAtIso: new Date(h.simulatedNowMs + 60_000).toISOString(),
        },
        expiresAtMs: h.simulatedNowMs + 60_000,
      });
      throw new Error('Simulated DDL failure triggering finally release while local lease appears valid');
    }
  };

  await assert.rejects(
    () => ensureSchema(),
    /Simulated DDL failure triggering finally release while local lease appears valid/,
  );

  // releaseMigrationLease() genuinely invoked kvs.transact().delete() and server condition rejected the stale owner
  assert.equal(h.kvsOps.transactDelete, 1);
  assert.equal(h.kvsOps.transactDeleteRejected, 1);
  assert.equal(h.kvsOps.plainDelete, 0);

  const survivingLease = h.entityStore.get('migration-lease:schema:migration:global:lease');
  assert.ok(survivingLease, 'Worker B lease must remain intact after Worker A conditional delete rejection');
  assert.equal((survivingLease.value as { owner: string }).owner, 'worker-b-active-owner');
});

test('Wave 7.2B (Gap 2): Two-isolate stalled-DDL across 60s expiry lets Worker B acquire/complete cleanly while resumed Worker A cannot checkpoint, run next DDL, duplicate __migrations, or delete Worker B lease', async (t) => {
  resetSchemaReadinessCacheForTest();
  const h = new Wave72MockHarness();
  h.seedUpTo(ALL_24_STEPS.slice(0, 21)); // v020, v021, v022 pending
  const mocks = h.installMocks();
  t.after(() => {
    resetSchemaReadinessCacheForTest();
    mocks.restore();
  });

  let releaseWorkerAV020!: () => void;
  let workerAV020Stalled!: () => void;
  const workerAV020Entered = new Promise<void>((r) => {
    workerAV020Stalled = r;
  });
  const workerAV020Gate = new Promise<void>((r) => {
    releaseWorkerAV020 = r;
  });

  let releaseWorkerBV021!: () => void;
  let workerBV021Active!: () => void;
  const workerBV021Entered = new Promise<void>((r) => {
    workerBV021Active = r;
  });
  const workerBV021Gate = new Promise<void>((r) => {
    releaseWorkerBV021 = r;
  });

  let advCallCount = 0;
  h.afterDdlHook = async (ddl) => {
    if (ddl.includes('CREATE TABLE IF NOT EXISTS rt_advisories')) {
      advCallCount += 1;
      if (advCallCount === 1) {
        // Suspend Worker A mid-flight inside v020 DDL AFTER TiDB execution, BEFORE returning to Worker A
        workerAV020Stalled();
        await workerAV020Gate;
      }
      return;
    }
    if (ddl.includes('CREATE TABLE IF NOT EXISTS rt_package_findings')) {
      // Pause Worker B briefly while it actively holds its newly acquired lease so we also verify lease survival on Worker A exit
      workerBV021Active();
      await workerBV021Gate;
    }
  };

  // 1. Worker A starts v020 migration and stalls in-flight inside executeDDL
  const isolateAPromise = ensureSchema();
  await workerAV020Entered;

  const workerALease = h.entityStore.get('migration-lease:schema:migration:global:lease')?.value as
    | { owner: string }
    | undefined;
  assert.ok(workerALease?.owner, 'Worker A initially held the lease');

  // 2. Advance past 60s lease TTL while Worker A's DDL HTTP call is in flight
  h.simulatedNowMs += 65_000;

  // 3. Independent Worker B isolate starts, acquires the expired lease, finishes v020, and enters v021
  resetSchemaReadinessCacheForTest();
  const isolateBPromise = ensureSchema();
  await workerBV021Entered;

  const workerBLease = h.entityStore.get('migration-lease:schema:migration:global:lease')?.value as
    | { owner: string }
    | undefined;
  assert.ok(workerBLease?.owner, 'Worker B must acquire a new lease after 60s TTL expiry');
  assert.notEqual(workerBLease.owner, workerALease.owner);
  assert.deepEqual(h.checkpointInserts, ['v020_advisories']);

  // 4. Resume Worker A while Worker B holds its active lease: Worker A must abort post-DDL without checkpointing or continuing
  releaseWorkerAV020();
  await assert.rejects(
    () => isolateAPromise,
    (err: unknown) => err instanceof SbomSchemaMigrationError && err.message.includes('lease expired'),
  );

  // Worker A did NOT insert a duplicate v020 checkpoint, dispatch v021/v022, or delete Worker B's lease
  assert.deepEqual(h.checkpointInserts, ['v020_advisories']);
  const survivingLeaseB = h.entityStore.get('migration-lease:schema:migration:global:lease')?.value as
    | { owner: string }
    | undefined;
  assert.equal(survivingLeaseB?.owner, workerBLease.owner, 'Worker B lease must survive Worker A exit');

  // 5. Let Worker B complete v021 and v022 cleanly
  releaseWorkerBV021();
  await isolateBPromise;

  assert.deepEqual(h.checkpointInserts, [
    'v020_advisories',
    'v021_package_findings',
    'v022_finding_observations',
  ]);
  assert.equal(h.migrations.length, 24);
  assert.equal(new Set(h.migrations.map((m) => m.name)).size, 24);
  assert.equal(
    h.executedDdls.filter((d) => d.includes('CREATE TABLE IF NOT EXISTS rt_package_findings')).length,
    1,
    'Worker A must never dispatch v021 after lease expiry',
  );
  assert.equal(
    h.executedDdls.filter((d) => d.includes('CREATE TABLE IF NOT EXISTS rt_finding_observations')).length,
    1,
    'Worker A must never dispatch v022 after lease expiry',
  );
  assert.equal(h.kvsOps.plainDelete, 0);
  assert.equal(h.entityStore.get('migration-lease:schema:migration:global:lease'), undefined);
});

test('Crash recovery (1 & 2): Initial acquisition preserves FAIL_IF_EXISTS and active unswept lease cannot be stolen', async (t) => {
  resetSchemaReadinessCacheForTest();
  const h = new Wave72MockHarness();
  h.lazyTtlSweep = true;
  h.seedUpTo(ALL_24_STEPS.slice(0, 21));
  const mocks = h.installMocks();
  t.after(() => {
    resetSchemaReadinessCacheForTest();
    mocks.restore();
  });

  let releaseWorkerADdl!: () => void;
  let workerAActive!: () => void;
  const workerAEntered = new Promise<void>((r) => {
    workerAActive = r;
  });
  const workerAGate = new Promise<void>((r) => {
    releaseWorkerADdl = r;
  });

  h.beforeDdlHook = async (ddl) => {
    if (ddl.includes('CREATE TABLE IF NOT EXISTS rt_advisories')) {
      workerAActive();
      await workerAGate;
    }
  };

  // 1. Initial acquisition uses FAIL_IF_EXISTS (zero transact().set() needed)
  const workerAPromise = ensureSchema();
  await workerAEntered;
  assert.equal(h.kvsOps.entitySet, 1);
  assert.equal(h.kvsOps.transactSet, 0);
  const initialLease = h.entityStore.get('migration-lease:schema:migration:global:lease')?.value as {
    owner: string;
    expiresAtIso: string;
  };
  assert.ok(initialLease?.owner);

  // 2. While lease is still active (only 30s elapsed < 60s expiry), Worker B must NOT steal it
  h.simulatedNowMs += 30_000;
  resetSchemaReadinessCacheForTest();
  await assert.rejects(
    () => ensureSchema(),
    (err: unknown) => err instanceof SbomSchemaMigrationError && err.message.includes('another isolate'),
  );
  assert.equal(h.kvsOps.transactSet, 0, 'Active lease must never trigger atomic takeover');
  const leaseAfterReject = h.entityStore.get('migration-lease:schema:migration:global:lease')?.value as {
    owner: string;
  };
  assert.equal(leaseAfterReject.owner, initialLease.owner);

  releaseWorkerADdl();
  await workerAPromise;
  assert.equal(h.migrations.length, 24);
});

test('Crash recovery (3, 6 & 7): Unswept crashed-owner lease is reclaimed atomically after expiry and stale owner cannot renew or delete replacement', async (t) => {
  resetSchemaReadinessCacheForTest();
  const h = new Wave72MockHarness();
  h.lazyTtlSweep = true;
  h.seedUpTo(ALL_24_STEPS.slice(0, 21)); // v020, v021, v022 pending
  const mocks = h.installMocks();
  t.after(() => {
    resetSchemaReadinessCacheForTest();
    mocks.restore();
  });

  // Simulate Worker A completing v020 DDL/checkpoint then crashing without releasing lease (no finally cleanup)
  const crashedOwner = 'crashed-isolate-owner-a';
  const crashedAcquiredAt = new Date(h.simulatedNowMs).toISOString();
  const crashedExpiresAtIso = new Date(h.simulatedNowMs + 60_000).toISOString();
  h.entityStore.set('migration-lease:schema:migration:global:lease', {
    value: { owner: crashedOwner, acquiredAt: crashedAcquiredAt, expiresAtIso: crashedExpiresAtIso },
    expiresAtMs: h.simulatedNowMs + 60_000,
  });
  // Advance past 60s expiry; lazyTtlSweep = true leaves the expired record present in KVS
  h.simulatedNowMs += 65_000;

  let releaseResumedCheck!: () => void;
  let workerBInV021!: () => void;
  const workerBEntered = new Promise<void>((r) => {
    workerBInV021 = r;
  });
  const workerBHold = new Promise<void>((r) => {
    releaseResumedCheck = r;
  });

  h.beforeDdlHook = async (ddl) => {
    if (ddl.includes('CREATE TABLE IF NOT EXISTS rt_package_findings')) {
      workerBInV021();
      await workerBHold;
    }
  };

  // Worker B hits FAIL_IF_EXISTS on unswept key, reads expired lease, and reclaims via atomic transact().set
  const workerBPromise = ensureSchema();
  await workerBEntered;

  const reclaimedLease = h.entityStore.get('migration-lease:schema:migration:global:lease')?.value as {
    owner: string;
    expiresAtIso: string;
  };
  assert.ok(reclaimedLease.owner && reclaimedLease.owner !== crashedOwner);
  assert.ok(h.kvsOps.transactSet >= 1);

  // Verify crashedOwner cannot overwrite or delete Worker B's replacement lease via FilterConditions.equalTo(crashedOwner)
  const { Filter, FilterConditions } = await import('@forge/kvs');
  await assert.rejects(() =>
    kvs
      .transact()
      .set(
        'schema:migration:global:lease',
        { owner: crashedOwner, acquiredAt: crashedAcquiredAt, expiresAtIso: new Date(h.simulatedNowMs + 60_000).toISOString() },
        {
          entityName: 'migration-lease',
          conditions: new Filter<{ owner: string; acquiredAt: string; expiresAtIso: string }>().and(
            'owner',
            FilterConditions.equalTo(crashedOwner),
          ),
        },
        { ttl: { value: 60, unit: 'SECONDS' } },
      )
      .execute(),
  );
  await assert.rejects(() =>
    kvs
      .transact()
      .delete('schema:migration:global:lease', {
        entityName: 'migration-lease',
        conditions: new Filter<{ owner: string; acquiredAt: string; expiresAtIso: string }>().and(
          'owner',
          FilterConditions.equalTo(crashedOwner),
        ),
      })
      .execute(),
  );

  // Worker B's lease must still be untouched before releasing Worker B to finish
  const stillWorkerB = h.entityStore.get('migration-lease:schema:migration:global:lease')?.value as { owner: string };
  assert.equal(stillWorkerB.owner, reclaimedLease.owner);

  releaseResumedCheck();
  await workerBPromise;

  assert.deepEqual(h.checkpointInserts, [
    'v020_advisories',
    'v021_package_findings',
    'v022_finding_observations',
  ]);
  assert.equal(h.migrations.length, 24);
  assert.equal(new Set(h.migrations.map((m) => m.name)).size, 24);
  assert.equal(h.kvsOps.plainDelete, 0);
  assert.equal(h.entityStore.get('migration-lease:schema:migration:global:lease'), undefined);
});

test('Crash recovery (4 & 5): Concurrent reclaimers allow only one winner, and concurrent renewal aborts takeover on expiresAtIso mismatch', async (t) => {
  // Part A (Test 4): Two concurrent reclaimers read the same expired unswept lease; only one atomic transact().set wins
  resetSchemaReadinessCacheForTest();
  const h1 = new Wave72MockHarness();
  h1.lazyTtlSweep = true;
  h1.seedUpTo(ALL_24_STEPS.slice(0, 21));
  const mocks1 = h1.installMocks();
  t.after(() => {
    resetSchemaReadinessCacheForTest();
    mocks1.restore();
  });

  const expiredLease = {
    owner: 'crashed-owner-race',
    acquiredAt: new Date(h1.simulatedNowMs - 70_000).toISOString(),
    expiresAtIso: new Date(h1.simulatedNowMs - 10_000).toISOString(),
  };
  h1.entityStore.set('migration-lease:schema:migration:global:lease', {
    value: expiredLease,
    expiresAtMs: h1.simulatedNowMs - 10_000,
  });

  // Pause the first reclaimer right before its atomic transact().set condition evaluation so the second reclaimer also reads the expired lease
  let firstReclaimerAtTransact!: () => void;
  const firstEnteredTransact = new Promise<void>((r) => {
    firstReclaimerAtTransact = r;
  });
  let allowFirstTransact!: () => void;
  const firstTransactGate = new Promise<void>((r) => {
    allowFirstTransact = r;
  });
  let transactCallCount = 0;
  h1.beforeTransactSetHook = async () => {
    transactCallCount += 1;
    if (transactCallCount === 1) {
      firstReclaimerAtTransact();
      await firstTransactGate;
    }
  };

  let holdWinnerInDdl!: () => void;
  const winnerHeld = new Promise<void>((r) => {
    holdWinnerInDdl = r;
  });
  let winnerStartedDdl!: () => void;
  const winnerAtDdl = new Promise<void>((r) => {
    winnerStartedDdl = r;
  });
  h1.beforeDdlHook = async (ddl) => {
    if (ddl.includes('CREATE TABLE IF NOT EXISTS rt_advisories')) {
      winnerStartedDdl();
      await winnerHeld;
    }
  };

  const reclaimer1 = ensureSchema();
  await firstEnteredTransact;

  // Reclaimer 2 reads the SAME expired lease while Reclaimer 1 is poised before transact().set, then Reclaimer 2 wins the atomic commit
  resetSchemaReadinessCacheForTest();
  const reclaimer2 = ensureSchema();
  await winnerAtDdl;

  const winnerLease = h1.entityStore.get('migration-lease:schema:migration:global:lease')?.value as { owner: string };
  assert.ok(winnerLease.owner && winnerLease.owner !== expiredLease.owner);

  // Release Reclaimer 1's blocked transact().set -> its owner+expiresAtIso condition MUST fail cleanly, poll & see active winner, then fail fast
  allowFirstTransact();
  await assert.rejects(
    () => reclaimer1,
    (err: unknown) => err instanceof SbomSchemaMigrationError && err.message.includes('another isolate'),
  );
  assert.ok(h1.kvsOps.transactSetRejected >= 1, 'Losing concurrent reclaimer must fail atomic condition check');

  // Winner still owns the lease and finishes cleanly
  const stillWinner = h1.entityStore.get('migration-lease:schema:migration:global:lease')?.value as { owner: string };
  assert.equal(stillWinner.owner, winnerLease.owner);
  holdWinnerInDdl();
  await reclaimer2;
  assert.equal(h1.migrations.length, 24);
  assert.equal(new Set(h1.migrations.map((m) => m.name)).size, 24);

  // Part B (Test 5): Renewal racing with takeover — same owner changes expiresAtIso while takeover is poised -> takeover rejected
  resetSchemaReadinessCacheForTest();
  const h2 = new Wave72MockHarness();
  h2.lazyTtlSweep = true;
  h2.seedUpTo(ALL_24_STEPS.slice(0, 21));
  const mocks2 = h2.installMocks();
  t.after(() => {
    resetSchemaReadinessCacheForTest();
    mocks2.restore();
  });

  const originalOwner = 'active-renewing-owner';
  const oldExpiresAtIso = new Date(h2.simulatedNowMs).toISOString();
  h2.entityStore.set('migration-lease:schema:migration:global:lease', {
    value: {
      owner: originalOwner,
      acquiredAt: new Date(h2.simulatedNowMs - 60_000).toISOString(),
      expiresAtIso: oldExpiresAtIso,
    },
    expiresAtMs: h2.simulatedNowMs,
  });

  // Before the takeover transact().set evaluates its condition, simulate originalOwner's concurrent renewal updating expiresAtIso (same owner!)
  let injectedConcurrentRenewal = false;
  h2.beforeTransactSetHook = () => {
    if (!injectedConcurrentRenewal) {
      injectedConcurrentRenewal = true;
      const renewedIso = new Date(h2.simulatedNowMs + 60_000).toISOString();
      h2.entityStore.set('migration-lease:schema:migration:global:lease', {
        value: {
          owner: originalOwner,
          acquiredAt: new Date(h2.simulatedNowMs - 60_000).toISOString(),
          expiresAtIso: renewedIso,
        },
        expiresAtMs: h2.simulatedNowMs + 60_000,
      });
    }
  };

  await assert.rejects(
    () => ensureSchema(),
    (err: unknown) => err instanceof SbomSchemaMigrationError && err.message.includes('another isolate'),
  );
  assert.equal(h2.kvsOps.transactSetRejected, 1, 'Takeover must reject when expiresAtIso changed via concurrent renewal');
  const survivedOwner = h2.entityStore.get('migration-lease:schema:migration:global:lease')?.value as {
    owner: string;
    expiresAtIso: string;
  };
  assert.equal(survivedOwner.owner, originalOwner);
  assert.notEqual(survivedOwner.expiresAtIso, oldExpiresAtIso);
  assert.equal(h2.executedDdls.length, 0);
});
