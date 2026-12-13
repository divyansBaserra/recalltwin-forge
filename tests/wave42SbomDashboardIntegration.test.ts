import test, { mock } from 'node:test';
import assert from 'node:assert/strict';
import api from '@forge/api';
import { kvs } from '@forge/kvs';
import { sql, UpdateQueryResponse } from '@forge/sql';
import {
  EdgeEvidenceRecord,
  PackageIdentityKind,
  PackageIdentityRecord,
  RegistryTrustLevel,
  SbomComponentMembershipRecord,
  SbomDocumentRecord,
} from '../src/domain/types';
import { ValidationError } from '../src/domain/validation';
import { validateReleaseGateTransition } from '../src/handlers/jiraGovernance';
import { uiResolverHandler } from '../src/handlers/uiResolver';
import { MAX_SBOM_RAW_BODY_BYTES } from '../src/services/sbomIngestService';
import { updateLotStatus } from '../src/storage/repository';
import { resetSchemaReadinessCacheForTest } from '../src/storage/schema';

const SHA256_APP = 'a'.repeat(64);
const SHA256_DEP = 'b'.repeat(64);

class Wave42MemorySql {
  suppliers = new Map<string, Record<string, unknown>>();
  lots = new Map<string, Record<string, unknown>>();
  identities = new Map<string, Record<string, unknown>>();
  assemblies = new Map<string, Record<string, unknown>>();
  edges = new Map<string, Record<string, unknown>>();
  artifacts = new Map<string, Record<string, unknown>>();
  sbomDocs = new Map<string, Record<string, unknown>>();
  sbomComponents = new Map<string, Record<string, unknown>>();
  edgeEvidence = new Map<string, Record<string, unknown>>();
  audits: Array<Record<string, unknown>> = [];
  queryLog: string[] = [];
  failOnSupplierUpsertCall: number | null = null;
  supplierUpsertCalls = 0;
  failOnEdgeEvidenceInsertCall: number | null = null;
  edgeEvidenceInsertCalls = 0;

  private dupErr(msg: string): Error & { context: { debug: { code: string; errno: number; message: string } } } {
    const err = new Error(msg) as Error & { context: { debug: { code: string; errno: number; message: string } } };
    err.context = { debug: { code: 'ER_DUP_ENTRY', errno: 1062, message: msg } };
    return err;
  }

  private okUpdate(matched: number): { rows: UpdateQueryResponse } {
    return {
      rows: {
        affectedRows: matched,
        fieldCount: 0,
        info: `Rows matched: ${matched}  Changed: ${matched}  Warnings: 0`,
        insertId: 0,
        serverStatus: 2,
        warningStatus: 0,
      },
    };
  }

  async executeDDL(statement: string): Promise<{ rows: unknown[] }> {
    const q = statement.replace(/\s+/g, ' ').trim();
    if (q === 'SELECT id, name, migratedAt FROM __migrations;') {
      return {
        rows: [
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
        ].map((name, idx) => ({ id: idx + 1, name, migratedAt: new Date() })),
      };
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
      execute: async () => this.run(query, params),
    };
    return handle;
  }

  private run(query: string, params: unknown[]): { rows: unknown } {
    this.queryLog.push(query);

    // Graph dataset reads
    if (query.startsWith('SELECT id, name, tier, region, risk_rating')) {
      const scope = String(params[0]);
      return { rows: Array.from(this.suppliers.values()).filter((r) => r.project_key === scope) };
    }
    if (query.startsWith('SELECT id, lot_code, part_number, part_name, supplier_id, firmware_version, status, unit_count, unit_cost_usd FROM rt_component_lots WHERE project_key = ?')) {
      const scope = String(params[0]);
      return { rows: Array.from(this.lots.values()).filter((r) => r.project_key === scope) };
    }
    if (query.startsWith('SELECT id, name, product_line, regulated_standard, sla_penalty_per_day_usd FROM rt_assemblies WHERE project_key = ? ORDER BY')) {
      const scope = String(params[0]);
      return { rows: Array.from(this.assemblies.values()).filter((r) => r.project_key === scope) };
    }
    if (query.startsWith('SELECT source_id, target_id, relation FROM rt_lot_edges WHERE project_key = ?')) {
      const scope = String(params[0]);
      return { rows: Array.from(this.edges.values()).filter((r) => r.project_key === scope) };
    }
    if (query.startsWith('SELECT id, kind, external_key, title')) {
      const scope = String(params[0]);
      return { rows: Array.from(this.artifacts.values()).filter((r) => r.project_key === scope) };
    }

    // Suppliers
    if (query.startsWith('SELECT project_key FROM rt_suppliers WHERE id = ?')) {
      this.supplierUpsertCalls += 1;
      if (this.failOnSupplierUpsertCall !== null && this.supplierUpsertCalls === this.failOnSupplierUpsertCall) {
        this.failOnSupplierUpsertCall = null;
        throw new Error('SECRET_TIDB_INTERNAL_SQL: connection refused on host db-shard-02');
      }
      const r = this.suppliers.get(String(params[0]));
      return { rows: r ? [{ project_key: r.project_key }] : [] };
    }
    if (query.startsWith('INSERT INTO rt_suppliers')) {
      const [id, name, tier, region, risk_rating, backup_supplier_id, max_weekly_capacity_units, project_key] = params;
      const key = String(id);
      if (this.suppliers.has(key)) throw this.dupErr(key);
      this.suppliers.set(key, { id: key, name, tier, region, risk_rating, backup_supplier_id, max_weekly_capacity_units, project_key });
      return { rows: [] };
    }
    if (query.startsWith('UPDATE rt_suppliers SET')) {
      const id = String(params[6]);
      const scope = String(params[7]);
      const r = this.suppliers.get(id);
      return r && r.project_key === scope ? this.okUpdate(1) : this.okUpdate(0);
    }

    // Lots
    if (query.startsWith('SELECT id FROM rt_component_lots WHERE project_key = ?')) {
      const [scope, q1, q2] = params.map((p) => String(p).toLowerCase());
      const found = Array.from(this.lots.values()).find(
        (r) => String(r.project_key).toLowerCase() === scope && (String(r.id).toLowerCase() === q1 || String(r.lot_code).toLowerCase() === q2),
      );
      return { rows: found ? [{ id: found.id }] : [] };
    }
    if (query.startsWith('SELECT project_key, lot_code, part_number FROM rt_component_lots WHERE id = ?')) {
      const r = this.lots.get(String(params[0]));
      return { rows: r ? [{ project_key: r.project_key, lot_code: r.lot_code, part_number: r.part_number }] : [] };
    }
    if (query.startsWith('SELECT project_key FROM rt_component_lots WHERE id = ?')) {
      const r = this.lots.get(String(params[0]));
      return { rows: r ? [{ project_key: r.project_key }] : [] };
    }
    if (query.includes('FROM rt_component_lots WHERE project_key = ? AND id IN (')) {
      const scope = String(params[0]);
      const ids = new Set(params.slice(1).map(String));
      return { rows: Array.from(this.lots.values()).filter((r) => r.project_key === scope && ids.has(String(r.id))) };
    }
    if (query.startsWith('INSERT INTO rt_component_lots')) {
      const [id, lot_code, part_number, part_name, supplier_id, firmware_version, status, unit_count, unit_cost_usd, project_key] = params;
      const key = String(id);
      if (this.lots.has(key)) throw this.dupErr(key);
      this.lots.set(key, { id: key, lot_code, part_number, part_name, supplier_id, firmware_version, status, unit_count, unit_cost_usd, project_key });
      return { rows: [] };
    }
    if (query.startsWith('UPDATE rt_component_lots SET lot_code = ?')) {
      const [lot_code, part_number, part_name, supplier_id, firmware_version, status, unit_count, unit_cost_usd, id, scope] = params;
      const r = this.lots.get(String(id));
      if (!r || r.project_key !== String(scope)) return this.okUpdate(0);
      Object.assign(r, { lot_code, part_number, part_name, supplier_id, firmware_version, status, unit_count, unit_cost_usd });
      return this.okUpdate(1);
    }
    if (query.startsWith('SELECT id, lot_code, part_number, part_name, supplier_id, firmware_version, status, unit_count, unit_cost_usd, project_key FROM rt_component_lots WHERE id = ?')) {
      const [id, scope] = params.map(String);
      const r = this.lots.get(id);
      return { rows: r && r.project_key === scope ? [r] : [] };
    }
    if (query.startsWith('UPDATE rt_component_lots SET status = ? WHERE id = ? AND project_key = ?')) {
      const [status, id, scope] = params.map(String);
      const r = this.lots.get(id);
      if (!r || r.project_key !== scope) return this.okUpdate(0);
      r.status = status;
      return this.okUpdate(1);
    }

    // Assemblies
    if (query.startsWith('SELECT project_key FROM rt_assemblies WHERE id = ?')) {
      const r = this.assemblies.get(String(params[0]));
      return { rows: r ? [{ project_key: r.project_key }] : [] };
    }
    if (query.startsWith('SELECT id, name, product_line, regulated_standard, sla_penalty_per_day_usd FROM rt_assemblies WHERE project_key = ? AND LOWER(name) = LOWER(?)')) {
      const [scope, name] = params.map(String);
      const found = Array.from(this.assemblies.values()).find(
        (a) => a.project_key === scope && String(a.name).toLowerCase() === name.toLowerCase(),
      );
      return { rows: found ? [found] : [] };
    }
    if (query.startsWith('INSERT INTO rt_assemblies')) {
      const [id, name, product_line, regulated_standard, sla_penalty_per_day_usd, project_key] = params;
      const key = String(id);
      if (this.assemblies.has(key)) throw this.dupErr(key);
      this.assemblies.set(key, { id: key, name, product_line, regulated_standard, sla_penalty_per_day_usd, project_key });
      return { rows: [] };
    }
    if (query.startsWith('UPDATE rt_assemblies SET')) {
      const id = String(params[4]);
      const scope = String(params[5]);
      const r = this.assemblies.get(id);
      return r && r.project_key === scope ? this.okUpdate(1) : this.okUpdate(0);
    }

    // Package Identities
    if (query.includes('FROM rt_package_identities WHERE project_key = ? ORDER BY lot_id ASC')) {
      const scope = String(params[0]);
      return {
        rows: Array.from(this.identities.values())
          .filter((r) => r.project_key === scope)
          .sort((a, b) => String(a.lot_id).localeCompare(String(b.lot_id))),
      };
    }
    if (query.includes('FROM rt_package_identities WHERE project_key = ? AND artifact_key_sha256 IN (')) {
      const scope = String(params[0]);
      const hashes = new Set(params.slice(1).map(String));
      return { rows: Array.from(this.identities.values()).filter((r) => r.project_key === scope && hashes.has(String(r.artifact_key_sha256))) };
    }
    if (query.includes('FROM rt_package_identities WHERE project_key = ? AND artifact_key_sha256 = ?')) {
      const [scope, hash] = params.map(String);
      const found = Array.from(this.identities.values()).find((r) => r.project_key === scope && r.artifact_key_sha256 === hash);
      return { rows: found ? [found] : [] };
    }
    if (query.startsWith('SELECT project_key, artifact_key_sha256, canonical_artifact_identity FROM rt_package_identities WHERE lot_id = ?')) {
      const r = this.identities.get(String(params[0]));
      return { rows: r ? [r] : [] };
    }
    if (query.startsWith('SELECT project_key, artifact_key_sha256, canonical_artifact_identity, registry_trust, digest_alg, digest_hex FROM rt_package_identities WHERE lot_id = ?')) {
      const r = this.identities.get(String(params[0]));
      return { rows: r ? [r] : [] };
    }
    if (query.includes('FROM rt_package_identities WHERE lot_id = ? AND project_key = ?')) {
      const [lotId, scope] = params.map(String);
      const r = this.identities.get(lotId);
      return { rows: r && r.project_key === scope ? [r] : [] };
    }
    if (query.startsWith('INSERT INTO rt_package_identities')) {
      const [
        lot_id, project_key, identity_kind, artifact_key_sha256, canonical_artifact_identity,
        canonical_purl, raw_purl, ecosystem, namespace, package_name, version_string,
        registry_origin, registry_trust, digest_alg, digest_hex, qualifiers_json, registry_alias,
      ] = params;
      const lotKey = String(lot_id);
      if (this.identities.has(lotKey)) throw this.dupErr(lotKey);
      for (const existing of this.identities.values()) {
        if (existing.project_key === String(project_key) && existing.artifact_key_sha256 === String(artifact_key_sha256)) {
          throw this.dupErr(`uq:${lotKey}`);
        }
      }
      this.identities.set(lotKey, {
        lot_id: lotKey, project_key, identity_kind: identity_kind as PackageIdentityKind, artifact_key_sha256, canonical_artifact_identity,
        canonical_purl, raw_purl, ecosystem, namespace, package_name, version_string,
        registry_origin, registry_trust: registry_trust as RegistryTrustLevel, digest_alg, digest_hex, qualifiers_json, registry_alias,
      });
      return { rows: [] };
    }
    if (query.startsWith('UPDATE rt_package_identities SET canonical_purl = ?')) {
      const [canonical_purl, raw_purl, registry_trust, digest_alg, digest_hex, qualifiers_json, registry_alias, lotId, scope, hash] = params;
      const r = this.identities.get(String(lotId));
      if (!r || r.project_key !== String(scope) || r.artifact_key_sha256 !== String(hash)) return this.okUpdate(0);
      Object.assign(r, { canonical_purl, raw_purl, registry_trust, digest_alg, digest_hex, qualifiers_json, registry_alias });
      return this.okUpdate(1);
    }

    // SBOM Documents
    if (query.includes('FROM rt_sbom_documents WHERE project_key = ? ORDER BY updated_at DESC')) {
      const scope = String(params[0]);
      return {
        rows: Array.from(this.sbomDocs.values())
          .filter((d) => d.project_key === scope)
          .sort((a, b) => String(b.updated_at).localeCompare(String(a.updated_at))),
      };
    }
    if (query.includes('FROM rt_sbom_documents WHERE project_key = ? AND payload_sha256 = ?')) {
      const [scope, sha] = params.map(String);
      const found = Array.from(this.sbomDocs.values()).find((d) => d.project_key === scope && d.payload_sha256 === sha);
      return { rows: found ? [found] : [] };
    }
    if (query.includes('FROM rt_sbom_documents WHERE project_key = ? AND serial_number = ? AND bom_version = ?')) {
      const [scope, serial, ver] = params;
      const found = Array.from(this.sbomDocs.values()).find(
        (d) => d.project_key === String(scope) && d.serial_number === String(serial) && Number(d.bom_version) === Number(ver),
      );
      return { rows: found ? [found] : [] };
    }
    if (query.startsWith('SELECT project_key FROM rt_sbom_documents WHERE id = ?')) {
      const r = this.sbomDocs.get(String(params[0]));
      return { rows: r ? [{ project_key: r.project_key }] : [] };
    }
    if (query.includes('FROM rt_sbom_documents WHERE id = ? AND project_key = ?')) {
      const [id, scope] = params.map(String);
      const r = this.sbomDocs.get(id);
      return { rows: r && r.project_key === scope ? [r] : [] };
    }
    if (query.startsWith('INSERT INTO rt_sbom_documents')) {
      const [id, project_key, spec_version, serial_number, bom_version, payload_sha256, component_count, edge_count, ingested_by, created_at, updated_at] = params;
      const key = String(id);
      if (this.sbomDocs.has(key)) throw this.dupErr(`PRIMARY:${key}`);
      this.sbomDocs.set(key, {
        id: key, project_key, bom_format: 'CycloneDX', spec_version, serial_number, bom_version, payload_sha256,
        lifecycle_state: 'RECEIVED', component_count, edge_count, error_summary: null, ingested_by, created_at, updated_at,
      });
      return { rows: [] };
    }
    if (query.startsWith('UPDATE rt_sbom_documents SET lifecycle_state = ?')) {
      const [lifecycle_state, component_count, edge_count, error_summary, updated_at, id, scope] = params;
      const r = this.sbomDocs.get(String(id));
      if (!r || r.project_key !== String(scope)) return this.okUpdate(0);
      if (query.includes("lifecycle_state <> 'COMPLETED'") && r.lifecycle_state === 'COMPLETED') {
        return this.okUpdate(0);
      }
      Object.assign(r, { lifecycle_state, component_count, edge_count, error_summary, updated_at });
      return this.okUpdate(1);
    }

    // SBOM Components
    if (query.includes('FROM rt_sbom_components WHERE project_key = ? ORDER BY sbom_id DESC')) {
      const scope = String(params[0]);
      return { rows: Array.from(this.sbomComponents.values()).filter((r) => r.project_key === scope) };
    }
    if (query.startsWith('SELECT membership_key, project_key, sbom_id, lot_id FROM rt_sbom_components WHERE membership_key IN (')) {
      const keys = new Set(params.map(String));
      return { rows: Array.from(this.sbomComponents.values()).filter((r) => keys.has(String(r.membership_key))) };
    }
    if (query.startsWith('INSERT INTO rt_sbom_components')) {
      for (let i = 0; i < params.length; i += 8) {
        const [membership_key, project_key, sbom_id, lot_id, bom_ref, component_role, component_type, raw_purl] = params.slice(i, i + 8);
        const k = String(membership_key);
        this.sbomComponents.set(k, { membership_key: k, project_key, sbom_id, lot_id, bom_ref, component_role, component_type, raw_purl });
      }
      return { rows: [] };
    }

    // Edges & Edge Evidence
    if (query.startsWith('SELECT edge_key, project_key FROM rt_lot_edges WHERE edge_key IN (')) {
      const keys = new Set(params.map(String));
      return { rows: Array.from(this.edges.values()).filter((r) => keys.has(String(r.edge_key))) };
    }
    if (query.startsWith('SELECT project_key FROM rt_lot_edges WHERE edge_key = ?')) {
      const r = this.edges.get(String(params[0]));
      return { rows: r ? [{ project_key: r.project_key }] : [] };
    }
    if (query.startsWith('INSERT INTO rt_lot_edges')) {
      for (let i = 0; i < params.length; i += 5) {
        const [edge_key, source_id, target_id, relation, project_key] = params.slice(i, i + 5);
        const k = String(edge_key);
        if (this.edges.has(k)) throw this.dupErr(k);
        this.edges.set(k, { edge_key: k, source_id, target_id, relation, project_key });
      }
      return { rows: [] };
    }
    if (query.startsWith('UPDATE rt_lot_edges SET')) {
      const [source_id, target_id, relation, edge_key, scope] = params;
      const r = this.edges.get(String(edge_key));
      if (!r || r.project_key !== String(scope)) return this.okUpdate(0);
      Object.assign(r, { source_id, target_id, relation });
      return this.okUpdate(1);
    }
    if (query.includes('FROM rt_edge_evidence WHERE project_key = ? ORDER BY observed_at DESC')) {
      const scope = String(params[0]);
      return { rows: Array.from(this.edgeEvidence.values()).filter((r) => r.project_key === scope) };
    }
    if (query.startsWith('SELECT evidence_key, project_key FROM rt_edge_evidence WHERE evidence_key IN (')) {
      const keys = new Set(params.map(String));
      return { rows: Array.from(this.edgeEvidence.values()).filter((r) => keys.has(String(r.evidence_key))) };
    }
    if (query.startsWith('INSERT INTO rt_edge_evidence')) {
      this.edgeEvidenceInsertCalls += 1;
      if (this.failOnEdgeEvidenceInsertCall !== null && this.edgeEvidenceInsertCalls === this.failOnEdgeEvidenceInsertCall) {
        this.failOnEdgeEvidenceInsertCall = null;
        throw new Error('SECRET_SQL_STACK at /var/task/tidb.js:99');
      }
      for (let i = 0; i < params.length; i += 8) {
        const [evidence_key, project_key, edge_key, sbom_id, source_id, target_id, relation, observed_at] = params.slice(i, i + 8);
        const k = String(evidence_key);
        this.edgeEvidence.set(k, { evidence_key: k, project_key, edge_key, sbom_id, source_id, target_id, relation, observed_at });
      }
      return { rows: [] };
    }

    // Linked Artifacts (for release gate regression)
    if (query.startsWith('SELECT id FROM rt_linked_artifacts WHERE project_key = ?')) {
      const [scope, q1, q2] = params.map((p) => String(p).toLowerCase());
      const found = Array.from(this.artifacts.values()).find(
        (r) => String(r.project_key).toLowerCase() === scope && (String(r.id).toLowerCase() === q1 || String(r.external_key).toLowerCase() === q2),
      );
      return { rows: found ? [{ id: found.id }] : [] };
    }
    if (query.startsWith('SELECT COUNT(*) AS match_count, MIN(id) AS single_id FROM rt_linked_artifacts')) {
      const keyLower = String(params[0]).toLowerCase();
      const scope = String(params[1]).trim().toUpperCase();
      const matches = Array.from(this.artifacts.values()).filter(
        (r) => r.kind === 'JIRA_ISSUE' && String(r.external_key).toLowerCase() === keyLower && String(r.project_key).trim().toUpperCase() === scope,
      );
      return { rows: [{ match_count: matches.length, single_id: matches[0]?.id ?? null }] };
    }
    if (query.startsWith('SELECT UPPER(TRIM(project_key)) AS project_key, COUNT(*) AS match_count')) {
      const keyLower = String(params[0]).toLowerCase();
      const matches = Array.from(this.artifacts.values()).filter(
        (r) => r.kind === 'JIRA_ISSUE' && String(r.external_key).toLowerCase() === keyLower,
      );
      if (matches.length === 0) return { rows: [] };
      const byProj = new Map<string, Array<Record<string, unknown>>>();
      for (const m of matches) {
        const p = String(m.project_key).trim().toUpperCase();
        const arr = byProj.get(p) ?? [];
        arr.push(m);
        byProj.set(p, arr);
      }
      return {
        rows: Array.from(byProj.entries()).map(([project_key, list]) => ({
          project_key,
          match_count: list.length,
          single_id: list[0]?.id ?? null,
        })),
      };
    }
    if (query.startsWith('SELECT project_key FROM rt_linked_artifacts WHERE id = ?')) {
      const r = this.artifacts.get(String(params[0]));
      return { rows: r ? [{ project_key: r.project_key }] : [] };
    }
    if (query.startsWith('INSERT INTO rt_linked_artifacts')) {
      const [id, kind, external_key, title, owner_account_id, owner_name, status, url, project_key] = params;
      const key = String(id);
      if (this.artifacts.has(key)) throw this.dupErr(key);
      this.artifacts.set(key, { id: key, kind, external_key, title, owner_account_id, owner_name, status, url, project_key });
      return { rows: [] };
    }

    // Audit Events
    if (query.startsWith('SELECT id, lot_id, actor_account_id, action_type, detail, created_at FROM rt_audit_events')) {
      const scope = String(params[0]);
      return { rows: this.audits.filter((a) => a.project_key === scope) };
    }
    if (query.startsWith('SELECT COUNT(*) AS cnt FROM rt_audit_events')) {
      const scope = String(params[0]);
      return { rows: [{ cnt: this.audits.filter((a) => a.project_key === scope).length }] };
    }
    if (query.startsWith('INSERT INTO rt_audit_events')) {
      const [id, lot_id, actor_account_id, action_type, detail, created_at, project_key] = params;
      this.audits.push({ id, lot_id, actor_account_id, action_type, detail, created_at, project_key });
      return { rows: [] };
    }
    return { rows: [] };
  }
}

function setupWave42Mocks(permsByProject: Record<string, Record<string, boolean>>) {
  const db = new Wave42MemorySql();
  const kvsStore = new Map<string, unknown>();

  mock.method(sql, 'executeDDL', (stmt: string) => db.executeDDL(stmt));
  mock.method(sql, 'prepare', (stmt: string) => db.prepare(stmt));
  mock.method(sql, 'executeRaw', async () => ({ rows: [] }));
  mock.method(kvs, 'get', async (k: string) => kvsStore.get(k) ?? null);
  mock.method(kvs, 'set', async (k: string, v: unknown) => {
    kvsStore.set(k, v);
  });
  mock.method(kvs, 'delete', async (k: string) => {
    kvsStore.delete(k);
  });
  mock.method(kvs, 'entity', (entityName: string) => ({
    get: async (k: string) => kvsStore.get(`${entityName}:${k}`) ?? undefined,
    set: async (k: string, v: unknown, opts?: { keyPolicy?: string }) => {
      const scopedKey = `${entityName}:${k}`;
      if (opts?.keyPolicy === 'FAIL_IF_EXISTS' && kvsStore.has(scopedKey)) {
        const err = new Error('Key already exists (FAIL_IF_EXISTS)') as Error & {
          code: string;
          responseDetails: { status: number };
        };
        err.code = 'KEY_ALREADY_EXISTS';
        err.responseDetails = { status: 409 };
        throw err;
      }
      kvsStore.set(scopedKey, v);
    },
    delete: async (k: string) => {
      kvsStore.delete(`${entityName}:${k}`);
    },
  }));
  mock.method(kvs, 'transact', () => {
    const ops: Array<() => void> = [];
    const builder = {
      set(key: string, value: unknown, entity?: { entityName: string; conditions?: { filters(): Array<{ property: string; condition: string; values: unknown[] }> } }) {
        ops.push(() => {
          const scopedKey = entity ? `${entity.entityName}:${key}` : key;
          if (entity?.conditions) {
            const cur = kvsStore.get(scopedKey) as Record<string, unknown> | undefined;
            for (const f of entity.conditions.filters()) {
              if (!cur || cur[f.property] !== f.values[0]) throw new Error('CONDITION_FAILED');
            }
          }
          kvsStore.set(scopedKey, value);
        });
        return builder;
      },
      delete(key: string, entity?: { entityName: string; conditions?: { filters(): Array<{ property: string; condition: string; values: unknown[] }> } }) {
        ops.push(() => {
          const scopedKey = entity ? `${entity.entityName}:${key}` : key;
          if (entity?.conditions) {
            const cur = kvsStore.get(scopedKey) as Record<string, unknown> | undefined;
            for (const f of entity.conditions.filters()) {
              if (!cur || cur[f.property] !== f.values[0]) throw new Error('CONDITION_FAILED');
            }
          }
          kvsStore.delete(scopedKey);
        });
        return builder;
      },
      async execute() {
        for (const op of ops) op();
      },
    };
    return builder;
  });
  mock.method(kvs, 'setSecret', async (k: string, v: unknown) => {
    kvsStore.set(k, v);
  });
  mock.method(kvs, 'getSecret', async (k: string) => kvsStore.get(k) ?? null);

  mock.method(api, 'asUser', () => ({
    requestTeamworkGraph: async () => ({ ok: false, status: 404, json: async () => ({}) }),
    requestJira: async (routeObj: { value?: string } | string) => {
      const path = typeof routeObj === 'string' ? routeObj : String(routeObj?.value ?? '');
      if (path.startsWith('/rest/api/3/mypermissions')) {
        const qIndex = path.indexOf('?');
        const sp = new URLSearchParams(qIndex >= 0 ? path.slice(qIndex + 1) : '');
        const permCsv = sp.get('permissions') ?? '';
        const projectKey = (sp.get('projectKey') || (sp.get('issueKey') ?? '').split('-')[0] || '').toUpperCase();
        const perms = permsByProject[projectKey] ?? {};
        const permissions: Record<string, { havePermission: boolean }> = {};
        for (const p of permCsv.split(',').filter(Boolean)) {
          permissions[p] = { havePermission: Boolean(perms[p]) };
        }
        return { ok: true, status: 200, json: async () => ({ permissions }) };
      }
      if (path.startsWith('/rest/api/3/project/')) {
        return { ok: true, status: 200, json: async () => [{ statuses: [{ name: 'To Do' }, { name: 'Done' }] }] };
      }
      if (path.startsWith('/rest/api/3/user/assignable/search')) {
        return { ok: true, status: 200, json: async () => [] };
      }
      if (path.startsWith('/rest/api/3/search/jql')) {
        return { ok: true, status: 200, json: async () => ({ issues: [] }) };
      }
      if (path.startsWith('/rest/api/3/issue/PROJA-200')) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            key: 'PROJA-200',
            fields: {
              summary: 'Track billing-api dependency release',
              status: { name: 'In Progress' },
              project: { key: 'PROJA' },
            },
          }),
        };
      }
      return { ok: false, status: 404, json: async () => ({}) };
    },
  }));

  return { db };
}

function makeCycloneDxBom(opts: { serialNumber: string; version: number }): string {
  return JSON.stringify({
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    serialNumber: opts.serialNumber,
    version: opts.version,
    metadata: {
      component: {
        'bom-ref': 'root-svc',
        type: 'application',
        name: 'billing-api',
        version: '2.0.0',
      },
    },
    components: [
      {
        'bom-ref': 'comp-app',
        type: 'library',
        name: 'auth-sdk',
        version: '2.4.0',
        purl: 'pkg:npm/%40acme/auth-sdk@2.4.0',
        hashes: [{ alg: 'SHA-256', content: SHA256_APP }],
      },
      {
        'bom-ref': 'comp-dep',
        type: 'library',
        name: 'jose',
        version: '5.2.0',
        purl: 'pkg:npm/jose@5.2.0',
        hashes: [{ alg: 'SHA-256', content: SHA256_DEP }],
      },
    ],
    dependencies: [
      { ref: 'root-svc', dependsOn: ['comp-app'] },
      { ref: 'comp-app', dependsOn: ['comp-dep'] },
    ],
  });
}

test('Wave 4.2: authorized SBOM ingestion, dashboard provenance visibility, manual PURL integration, and project isolation', async (t) => {
  resetSchemaReadinessCacheForTest();
  const { db } = setupWave42Mocks({
    PROJA: { BROWSE_PROJECTS: true, EDIT_ISSUES: true },
    PROJB: { BROWSE_PROJECTS: true, EDIT_ISSUES: true },
    PROJC: { BROWSE_PROJECTS: false, EDIT_ISSUES: false },
  });
  t.after(() => {
    resetSchemaReadinessCacheForTest();
    mock.restoreAll();
  });

  const bomA = makeCycloneDxBom({ serialNumber: 'urn:uuid:proja-bom-001', version: 1 });

  // 1. Unauthorized ingestion rejected BEFORE any SQL reads/writes
  db.queryLog = [];
  await assert.rejects(
    () =>
      uiResolverHandler(
        {
          call: { functionKey: 'ingestCycloneDxAction', payload: { rawBody: bomA } },
          context: { extension: { project: { key: 'PROJC' } } },
        },
        { principal: { accountId: 'viewer-c' } },
      ),
    ValidationError,
  );
  await assert.rejects(
    () =>
      uiResolverHandler(
        {
          call: { functionKey: 'ingestCycloneDxAction', payload: { rawBody: bomA } },
          context: { extension: { project: { key: 'PROJA' } } },
        },
        {},
      ),
    ValidationError,
  );
  assert.equal(db.queryLog.length, 0);

  // 2. Invalid (SPDX) and oversized SBOM rejected cleanly with zero writes
  await assert.rejects(
    () =>
      uiResolverHandler(
        {
          call: {
            functionKey: 'ingestCycloneDxAction',
            payload: { rawBody: JSON.stringify({ spdxVersion: 'SPDX-2.3', SPDXID: 'SPDXRef-DOCUMENT' }) },
          },
          context: { extension: { project: { key: 'PROJA' } } },
        },
        { principal: { accountId: 'lead-a' } },
      ),
    /SPDX/i,
  );
  await assert.rejects(
    () =>
      uiResolverHandler(
        {
          call: {
            functionKey: 'ingestCycloneDxAction',
            payload: { rawBody: 'x'.repeat(MAX_SBOM_RAW_BODY_BYTES + 10) },
          },
          context: { extension: { project: { key: 'PROJA' } } },
        },
        { principal: { accountId: 'lead-a' } },
      ),
    /exceeds raw UTF-8 limit/i,
  );
  assert.equal(db.sbomDocs.size, 0);

  // 3. Authorized ingestion in PROJA creates COMPLETED document, identities, memberships, and edge evidence
  const ingestRes = (await uiResolverHandler(
    {
      call: { functionKey: 'ingestCycloneDxAction', payload: { rawBody: bomA } },
      context: { extension: { project: { key: 'PROJA' } } },
    },
    { principal: { accountId: 'lead-a' } },
  )) as {
    status: string;
    sbomId: string;
    lifecycleState: string;
    componentCount: number;
    edgeCount: number;
    createdLotIds: string[];
  };
  assert.equal(ingestRes.status, 'INGESTED');
  assert.equal(ingestRes.lifecycleState, 'COMPLETED');
  assert.equal(ingestRes.componentCount, 2);
  assert.equal(ingestRes.edgeCount, 2);

  // 4. Dashboard visibility exposes SBOM document, package identities (PURL, digest, trust), and edge evidence
  const dashA = (await uiResolverHandler(
    {
      call: { functionKey: 'getDashboardState', payload: {} },
      context: { extension: { project: { key: 'PROJA' } } },
    },
    { principal: { accountId: 'lead-a' } },
  )) as {
    packageIdentities: PackageIdentityRecord[];
    sbomDocuments: SbomDocumentRecord[];
    sbomComponents: SbomComponentMembershipRecord[];
    edgeEvidence: EdgeEvidenceRecord[];
  };
  assert.equal(dashA.sbomDocuments.length, 1);
  assert.equal(dashA.sbomDocuments[0].lifecycleState, 'COMPLETED');
  assert.equal(dashA.sbomDocuments[0].serialNumber, 'urn:uuid:proja-bom-001');
  assert.equal(dashA.sbomDocuments[0].bomVersion, 1);
  assert.equal(dashA.sbomDocuments[0].ingestedBy, 'lead-a');
  assert.equal(dashA.packageIdentities.length, 2);
  const authIdentity = dashA.packageIdentities.find((p) => p.packageName === 'auth-sdk');
  assert.ok(authIdentity);
  assert.equal(authIdentity.identityKind, 'PURL');
  assert.equal(authIdentity.canonicalPurl, 'pkg:npm/%40acme/auth-sdk@2.4.0');
  assert.equal(authIdentity.namespace, '@acme');
  assert.equal(authIdentity.digestHex, SHA256_APP);
  assert.equal(authIdentity.registryTrust, 'UNKNOWN');
  assert.equal(authIdentity.registryOrigin, 'UNSPECIFIED');
  assert.equal(dashA.sbomComponents.length, 2);
  assert.equal(dashA.edgeEvidence.length, 2);

  // Place child dependency jose on hold and verify Wave 4.1 release-gate still blocks parent auth-sdk
  const depIdentity = dashA.packageIdentities.find((p) => p.packageName === 'jose');
  assert.ok(depIdentity);
  await updateLotStatus(depIdentity.lotId, 'QUARANTINED', 'lead-a', 'CVE check hold', 'PROJA');

  await uiResolverHandler(
    {
      call: {
        functionKey: 'linkIssueToLotAction',
        payload: { lotId: authIdentity.lotId, issueKey: 'PROJA-200' },
      },
      context: { extension: { project: { key: 'PROJA' } } },
    },
    { principal: { accountId: 'lead-a' } },
  );
  const gateBlocked = await validateReleaseGateTransition({
    issue: { key: 'PROJA-200', fields: { summary: 'Release auth-sdk', project: { key: 'PROJA' } } },
  });
  assert.equal(gateBlocked.result, false);

  // 5. Manual creation with existing PURL resolves existing lot anchor without duplicating lot or downgrading status
  const resolvedManual = (await uiResolverHandler(
    {
      call: {
        functionKey: 'createLotAction',
        payload: {
          lotCode: 'REL-JOSE-MANUAL',
          partNumber: 'jose',
          partName: 'jose JWS library',
          purl: 'pkg:npm/jose@5.2.0',
          status: 'CLEARED',
          unitCount: 15,
          unitCostUsd: 50,
          supplierId: String(Array.from(db.suppliers.values()).find((s) => s.project_key === 'PROJA')?.id),
          autoCreateCapa: false,
        },
      },
      context: { extension: { project: { key: 'PROJA' } } },
    },
    { principal: { accountId: 'lead-a' } },
  )) as { lot: { id: string; status: string }; identity: PackageIdentityRecord; identityResolution: string };
  assert.equal(resolvedManual.lot.id, depIdentity.lotId);
  assert.equal(resolvedManual.lot.status, 'QUARANTINED');
  assert.equal(resolvedManual.identityResolution, 'REUSED_EXISTING');

  // 6. Manual creation with a new PURL AND manual creation without PURL both persist package identities
  const manualPurlRes = (await uiResolverHandler(
    {
      call: {
        functionKey: 'createLotAction',
        payload: {
          lotCode: 'REL-RATE-1',
          partNumber: '@core/rate-limiter',
          partName: 'Rate Limiter',
          purl: 'pkg:npm/%40core/rate-limiter@2.1.0?repository_url=https://registry.npmjs.org',
          status: 'AT_RISK',
          unitCount: 120,
          unitCostUsd: 40,
          newSupplierName: 'Manual npm Registry',
          newSupplierRegion: 'us-east-1',
          autoCreateCapa: false,
        },
      },
      context: { extension: { project: { key: 'PROJA' } } },
    },
    { principal: { accountId: 'lead-a' } },
  )) as { lot: { id: string }; identity: PackageIdentityRecord };
  assert.equal(manualPurlRes.identity.identityKind, 'PURL');
  assert.equal(
    manualPurlRes.identity.canonicalPurl,
    'pkg:npm/%40core/rate-limiter@2.1.0?repository_url=https%3A%2F%2Fregistry.npmjs.org',
  );
  assert.equal(manualPurlRes.identity.registryTrust, 'CLAIMED_PUBLIC');
  assert.equal(manualPurlRes.identity.lotId, manualPurlRes.lot.id);

  const manualLegacyRes = (await uiResolverHandler(
    {
      call: {
        functionKey: 'createLotAction',
        payload: {
          lotCode: 'REL-LEGACY-1',
          partNumber: 'internal-daemon',
          partName: 'Legacy Daemon',
          status: 'CLEARED',
          unitCount: 10,
          unitCostUsd: 20,
          newSupplierName: 'Manual Internal Registry',
          newSupplierRegion: 'us-west-2',
          autoCreateCapa: false,
        },
      },
      context: { extension: { project: { key: 'PROJA' } } },
    },
    { principal: { accountId: 'lead-a' } },
  )) as { lot: { id: string }; identity: PackageIdentityRecord };
  assert.equal(manualLegacyRes.identity.identityKind, 'LEGACY_COMPONENT');
  assert.equal(manualLegacyRes.identity.canonicalPurl, null);

  // 7. Cross-project isolation: PROJB gets its own identity for the same PURL and NEVER sees PROJA data
  const manualProjB = (await uiResolverHandler(
    {
      call: {
        functionKey: 'createLotAction',
        payload: {
          lotCode: 'REL-JOSE-B',
          partNumber: 'jose',
          partName: 'jose JWS library',
          purl: 'pkg:npm/jose@5.2.0',
          status: 'CLEARED',
          unitCount: 20,
          unitCostUsd: 10,
          newSupplierName: 'PROJB Registry',
          newSupplierRegion: 'eu-west-1',
          autoCreateCapa: false,
        },
      },
      context: { extension: { project: { key: 'PROJB' } } },
    },
    { principal: { accountId: 'lead-b' } },
  )) as { lot: { id: string }; identity: PackageIdentityRecord };
  assert.notEqual(manualProjB.lot.id, depIdentity.lotId);

  const dashB = (await uiResolverHandler(
    {
      call: { functionKey: 'getDashboardState', payload: {} },
      context: { extension: { project: { key: 'PROJB' } } },
    },
    { principal: { accountId: 'lead-b' } },
  )) as {
    packageIdentities: PackageIdentityRecord[];
    sbomDocuments: SbomDocumentRecord[];
    sbomComponents: SbomComponentMembershipRecord[];
    edgeEvidence: EdgeEvidenceRecord[];
  };
  assert.equal(dashB.sbomDocuments.length, 0);
  assert.equal(dashB.sbomComponents.length, 0);
  assert.equal(dashB.edgeEvidence.length, 0);
  assert.equal(dashB.packageIdentities.length, 1);
  assert.equal(dashB.packageIdentities[0].projectKey, 'PROJB');

  // Unauthorized dashboard read in PROJC fails before SQL
  db.queryLog = [];
  await assert.rejects(
    () =>
      uiResolverHandler(
        {
          call: { functionKey: 'getDashboardState', payload: {} },
          context: { extension: { project: { key: 'PROJC' } } },
        },
        { principal: { accountId: 'viewer-c' } },
      ),
    ValidationError,
  );
  assert.equal(db.queryLog.length, 0);
});

test('Wave 4.2: PARTIAL and FAILED SBOM documents surface accurately in dashboard and never leak SQL errors or appear COMPLETED', async (t) => {
  resetSchemaReadinessCacheForTest();
  const { db } = setupWave42Mocks({
    PROJA: { BROWSE_PROJECTS: true, EDIT_ISSUES: true },
  });
  t.after(() => {
    resetSchemaReadinessCacheForTest();
    mock.restoreAll();
  });

  // 1. Mid-write failure during edge evidence -> PARTIAL persisted, resolver throws sanitized error
  const bomPartial = makeCycloneDxBom({ serialNumber: 'urn:uuid:proja-bom-partial', version: 1 });
  db.failOnEdgeEvidenceInsertCall = 1;
  await assert.rejects(
    () =>
      uiResolverHandler(
        {
          call: { functionKey: 'ingestCycloneDxAction', payload: { rawBody: bomPartial } },
          context: { extension: { project: { key: 'PROJA' } } },
        },
        { principal: { accountId: 'lead-a' } },
      ),
    (err: unknown) => {
      assert.ok(err instanceof Error);
      assert.match(err.message, /PARTIAL/);
      assert.equal(err.message.includes('SECRET_SQL_STACK'), false);
      return true;
    },
  );

  // 2. Failure before component writes (supplier step) -> FAILED persisted, resolver throws sanitized error
  const bomFailed = makeCycloneDxBom({ serialNumber: 'urn:uuid:proja-bom-failed', version: 1 });
  db.failOnSupplierUpsertCall = 1;
  await assert.rejects(
    () =>
      uiResolverHandler(
        {
          call: { functionKey: 'ingestCycloneDxAction', payload: { rawBody: bomFailed } },
          context: { extension: { project: { key: 'PROJA' } } },
        },
        { principal: { accountId: 'lead-a' } },
      ),
    (err: unknown) => {
      assert.ok(err instanceof Error);
      assert.match(err.message, /FAILED/);
      assert.equal(err.message.includes('SECRET_TIDB_INTERNAL_SQL'), false);
      return true;
    },
  );

  const dash = (await uiResolverHandler(
    {
      call: { functionKey: 'getDashboardState', payload: {} },
      context: { extension: { project: { key: 'PROJA' } } },
    },
    { principal: { accountId: 'lead-a' } },
  )) as { sbomDocuments: SbomDocumentRecord[] };

  assert.equal(dash.sbomDocuments.length, 2);
  const bySerial = new Map(dash.sbomDocuments.map((d) => [d.serialNumber, d]));
  const partialDoc = bySerial.get('urn:uuid:proja-bom-partial');
  const failedDoc = bySerial.get('urn:uuid:proja-bom-failed');
  assert.equal(partialDoc?.lifecycleState, 'PARTIAL');
  assert.equal(failedDoc?.lifecycleState, 'FAILED');
  assert.equal((partialDoc?.errorSummary ?? '').includes('SECRET_SQL_STACK'), false);
  assert.equal((failedDoc?.errorSummary ?? '').includes('SECRET_TIDB_INTERNAL_SQL'), false);
});
