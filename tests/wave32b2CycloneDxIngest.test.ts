import test, { mock } from 'node:test';
import assert from 'node:assert/strict';
import api from '@forge/api';
import { kvs } from '@forge/kvs';
import { ForgeSQLAPIError, sql, UpdateQueryResponse } from '@forge/sql';
import { graph } from '@forge/teamwork-graph';
import { MAX_CYCLONEDX_COMPONENTS, parseCycloneDxDocument } from '../src/domain/cyclonedx';
import { PackageIdentityKind, RegistryTrustLevel } from '../src/domain/types';
import { ValidationError } from '../src/domain/validation';
import { uiResolverHandler } from '../src/handlers/uiResolver';
import { ingestSbomWebhook } from '../src/handlers/webhookIngest';
import {
  ingestCycloneDxSbom,
  MAX_SBOM_RAW_BODY_BYTES,
  PartialSbomIngestionError,
} from '../src/services/sbomIngestService';
import { normalizePurlPackageIdentity } from '../src/domain/packageIdentity';
import {
  clearWorkspaceRecords,
  listEdgeEvidenceForSbom,
  listSbomComponentMemberships,
  upsertEdge,
  upsertLot,
  upsertLotWithIdentity,
} from '../src/storage/repository';
import {
  ensureSchema,
  resetSchemaReadinessCacheForTest,
  SbomSchemaMigrationError,
} from '../src/storage/schema';

const SHA256_DEP = 'c'.repeat(64);
const SHA256_LIB = 'd'.repeat(64);

class CycloneDxMemorySql {
  suppliers = new Map<string, { id: string; project_key: string; name: string }>();
  lots = new Map<string, Record<string, unknown>>();
  identities = new Map<string, Record<string, unknown>>();
  assemblies = new Map<string, Record<string, unknown>>();
  edges = new Map<string, { edge_key: string; source_id: string; target_id: string; relation: string; project_key: string }>();
  sbomDocs = new Map<string, Record<string, unknown>>();
  sbomComponents = new Map<string, Record<string, unknown>>();
  edgeEvidence = new Map<string, Record<string, unknown>>();
  audits: Array<Record<string, unknown>> = [];
  queryLog: string[] = [];
  failOnSupplierUpsertCall: number | null = null;
  supplierUpsertCalls = 0;
  failOnMembershipInsertCall: number | null = null;
  membershipInsertCalls = 0;
  failOnEdgeEvidenceInsertCall: number | null = null;
  edgeEvidenceInsertCalls = 0;
  beforeSbomDocInsert?: () => void;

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

    if (query.startsWith('SELECT project_key FROM rt_suppliers WHERE id = ?')) {
      this.supplierUpsertCalls += 1;
      if (this.failOnSupplierUpsertCall !== null && this.supplierUpsertCalls === this.failOnSupplierUpsertCall) {
        this.failOnSupplierUpsertCall = null;
        throw new Error('Simulated TiDB failure on supplier lookup');
      }
      const r = this.suppliers.get(String(params[0]));
      return { rows: r ? [{ project_key: r.project_key }] : [] };
    }
    if (query.startsWith('INSERT INTO rt_suppliers')) {
      const [id, name, , , , , , project_key] = params.map(String);
      if (this.suppliers.has(id)) throw this.dupErr(id);
      this.suppliers.set(id, { id, name, project_key });
      return { rows: [] };
    }
    if (query.startsWith('UPDATE rt_suppliers SET')) {
      const id = String(params[6]);
      const scope = String(params[7]);
      const r = this.suppliers.get(id);
      return r && r.project_key === scope ? this.okUpdate(1) : this.okUpdate(0);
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
      return {
        rows: Array.from(this.lots.values()).filter((r) => r.project_key === scope && ids.has(String(r.id))),
      };
    }
    if (query.startsWith('SELECT id, lot_code, part_number, part_name, supplier_id, firmware_version, status, unit_count, unit_cost_usd FROM rt_component_lots WHERE id = ? AND project_key = ?')) {
      const [id, scope] = params.map(String);
      const r = this.lots.get(id);
      return { rows: r && r.project_key === scope ? [r] : [] };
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

    if (query.includes('FROM rt_package_identities WHERE project_key = ? AND artifact_key_sha256 IN (')) {
      const scope = String(params[0]);
      const hashes = new Set(params.slice(1).map(String));
      return {
        rows: Array.from(this.identities.values()).filter(
          (r) => r.project_key === scope && hashes.has(String(r.artifact_key_sha256)),
        ),
      };
    }
    if (query.includes('FROM rt_package_identities WHERE project_key = ? AND artifact_key_sha256 = ?')) {
      const [scope, hash] = params.map(String);
      const found = Array.from(this.identities.values()).find(
        (r) => r.project_key === scope && r.artifact_key_sha256 === hash,
      );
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
      if (this.beforeSbomDocInsert) {
        const hook = this.beforeSbomDocInsert;
        this.beforeSbomDocInsert = undefined;
        hook();
      }
      const [id, project_key, spec_version, serial_number, bom_version, payload_sha256, component_count, edge_count, ingested_by, created_at, updated_at] = params;
      const key = String(id);
      if (this.sbomDocs.has(key)) throw this.dupErr(`PRIMARY:${key}`);
      for (const existing of this.sbomDocs.values()) {
        if (existing.project_key === String(project_key) && existing.payload_sha256 === String(payload_sha256)) {
          throw this.dupErr('uq_rt_sbom_doc_proj_sha');
        }
        if (
          serial_number !== null &&
          existing.project_key === String(project_key) &&
          existing.serial_number === String(serial_number) &&
          Number(existing.bom_version) === Number(bom_version)
        ) {
          throw this.dupErr('uq_rt_sbom_doc_proj_serial');
        }
      }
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

    if (query.startsWith('SELECT membership_key, project_key, sbom_id, lot_id FROM rt_sbom_components WHERE membership_key IN (')) {
      const keys = new Set(params.map(String));
      return {
        rows: Array.from(this.sbomComponents.values()).filter((r) => keys.has(String(r.membership_key))),
      };
    }
    if (query.startsWith('INSERT INTO rt_sbom_components')) {
      this.membershipInsertCalls += 1;
      if (this.failOnMembershipInsertCall !== null && this.membershipInsertCalls === this.failOnMembershipInsertCall) {
        this.failOnMembershipInsertCall = null;
        throw new Error('Simulated TiDB timeout during component membership write');
      }
      const pending: Array<Record<string, unknown>> = [];
      for (let i = 0; i < params.length; i += 8) {
        const [membership_key, project_key, sbom_id, lot_id, bom_ref, component_role, component_type, raw_purl] = params.slice(i, i + 8);
        const k = String(membership_key);
        if (this.sbomComponents.has(k) || pending.some((p) => p.membership_key === k)) {
          throw this.dupErr(k);
        }
        pending.push({ membership_key: k, project_key, sbom_id, lot_id, bom_ref, component_role, component_type, raw_purl });
      }
      for (const row of pending) {
        this.sbomComponents.set(String(row.membership_key), row);
      }
      return { rows: [] };
    }
    if (query.startsWith('SELECT project_key, sbom_id, lot_id FROM rt_sbom_components WHERE membership_key = ?')) {
      const r = this.sbomComponents.get(String(params[0]));
      return { rows: r ? [r] : [] };
    }
    if (query.includes('FROM rt_sbom_components WHERE project_key = ? AND sbom_id = ?')) {
      const [scope, sbomId] = params.map(String);
      return {
        rows: Array.from(this.sbomComponents.values()).filter((r) => r.project_key === scope && r.sbom_id === sbomId),
      };
    }

    if (query.startsWith('SELECT edge_key, project_key FROM rt_lot_edges WHERE edge_key IN (')) {
      const keys = new Set(params.map(String));
      return {
        rows: Array.from(this.edges.values())
          .filter((r) => keys.has(r.edge_key))
          .map((r) => ({ edge_key: r.edge_key, project_key: r.project_key })),
      };
    }
    if (query.startsWith('SELECT project_key FROM rt_lot_edges WHERE edge_key = ?')) {
      const r = this.edges.get(String(params[0]));
      return { rows: r ? [{ project_key: r.project_key }] : [] };
    }
    if (query.startsWith('INSERT INTO rt_lot_edges')) {
      const pending: Array<{ edge_key: string; source_id: string; target_id: string; relation: string; project_key: string }> = [];
      for (let i = 0; i < params.length; i += 5) {
        const [edge_key, source_id, target_id, relation, project_key] = params.slice(i, i + 5).map(String);
        if (this.edges.has(edge_key) || pending.some((p) => p.edge_key === edge_key)) {
          throw this.dupErr(edge_key);
        }
        pending.push({ edge_key, source_id, target_id, relation, project_key });
      }
      for (const row of pending) {
        this.edges.set(row.edge_key, row);
      }
      return { rows: [] };
    }
    if (query.startsWith('SELECT evidence_key, project_key FROM rt_edge_evidence WHERE evidence_key IN (')) {
      const keys = new Set(params.map(String));
      return {
        rows: Array.from(this.edgeEvidence.values())
          .filter((r) => keys.has(String(r.evidence_key)))
          .map((r) => ({ evidence_key: r.evidence_key, project_key: r.project_key })),
      };
    }
    if (query.startsWith('SELECT project_key FROM rt_edge_evidence WHERE evidence_key = ?')) {
      const r = this.edgeEvidence.get(String(params[0]));
      return { rows: r ? [{ project_key: r.project_key }] : [] };
    }
    if (query.startsWith('INSERT INTO rt_edge_evidence')) {
      this.edgeEvidenceInsertCalls += 1;
      if (this.failOnEdgeEvidenceInsertCall !== null && this.edgeEvidenceInsertCalls === this.failOnEdgeEvidenceInsertCall) {
        this.failOnEdgeEvidenceInsertCall = null;
        throw new Error('Simulated TiDB timeout during edge evidence write');
      }
      const pending: Array<Record<string, unknown>> = [];
      for (let i = 0; i < params.length; i += 8) {
        const [evidence_key, project_key, edge_key, sbom_id, source_id, target_id, relation, observed_at] = params.slice(i, i + 8);
        const k = String(evidence_key);
        if (this.edgeEvidence.has(k) || pending.some((p) => p.evidence_key === k)) {
          throw this.dupErr(k);
        }
        pending.push({ evidence_key: k, project_key, edge_key, sbom_id, source_id, target_id, relation, observed_at });
      }
      for (const row of pending) {
        this.edgeEvidence.set(String(row.evidence_key), row);
      }
      return { rows: [] };
    }
    if (query.includes('FROM rt_edge_evidence WHERE project_key = ? AND sbom_id = ?')) {
      const [scope, sbomId] = params.map(String);
      return {
        rows: Array.from(this.edgeEvidence.values()).filter((r) => r.project_key === scope && r.sbom_id === sbomId),
      };
    }

    if (query.startsWith('INSERT INTO rt_audit_events')) {
      const [id, lot_id, actor_account_id, action_type, detail, created_at, project_key] = params;
      this.audits.push({ id, lot_id, actor_account_id, action_type, detail, created_at, project_key });
      return { rows: [] };
    }

    if (query.startsWith('DELETE FROM ')) {
      const scope = String(params[0]);
      if (query.includes('rt_edge_evidence')) for (const [k, v] of this.edgeEvidence) if (v.project_key === scope) this.edgeEvidence.delete(k);
      if (query.includes('rt_sbom_components')) for (const [k, v] of this.sbomComponents) if (v.project_key === scope) this.sbomComponents.delete(k);
      if (query.includes('rt_sbom_documents')) for (const [k, v] of this.sbomDocs) if (v.project_key === scope) this.sbomDocs.delete(k);
      if (query.includes('rt_package_identities')) for (const [k, v] of this.identities) if (v.project_key === scope) this.identities.delete(k);
      if (query.includes('rt_component_lots')) for (const [k, v] of this.lots) if (v.project_key === scope) this.lots.delete(k);
      if (query.includes('rt_lot_edges')) for (const [k, v] of this.edges) if (v.project_key === scope) this.edges.delete(k);
      if (query.includes('rt_assemblies')) for (const [k, v] of this.assemblies) if (v.project_key === scope) this.assemblies.delete(k);
      if (query.includes('rt_suppliers')) for (const [k, v] of this.suppliers) if (v.project_key === scope) this.suppliers.delete(k);
      return { rows: [] };
    }
    return { rows: [] };
  }
}

function sampleCycloneDxBom(overrides: Record<string, unknown> = {}): string {
  return JSON.stringify({
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    serialNumber: 'urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79',
    version: 1,
    metadata: {
      component: {
        type: 'application',
        'bom-ref': 'checkout-api',
        name: 'Checkout & Billing API',
        version: '2.1.0',
      },
    },
    components: [
      {
        type: 'library',
        'bom-ref': 'pkg-express',
        name: 'express',
        version: '4.19.2',
        purl: 'pkg:npm/express@4.19.2',
        hashes: [{ alg: 'SHA-256', content: SHA256_LIB }],
      },
      {
        type: 'library',
        'bom-ref': 'pkg-lodash',
        name: 'lodash',
        version: '4.17.21',
        purl: `pkg:npm/lodash@4.17.21?checksum=sha256:${SHA256_DEP}`,
      },
    ],
    dependencies: [
      { ref: 'checkout-api', dependsOn: ['pkg-express'] },
      { ref: 'pkg-express', dependsOn: ['pkg-lodash'] },
    ],
    ...overrides,
  });
}

test('Wave 3.2B.2: CycloneDX 1.4-1.6 parser validates schema strictly and rejects SPDX, unsupported versions, and malformed BOMs', () => {
  for (const specVersion of ['1.4', '1.5', '1.6'] as const) {
    const parsed = parseCycloneDxDocument(JSON.parse(sampleCycloneDxBom({ specVersion })));
    assert.equal(parsed.specVersion, specVersion);
    assert.equal(parsed.components.length, 2);
    assert.equal(parsed.dependencies.length, 2);
  }

  // Reject SPDX and unsupported versions explicitly
  assert.throws(() => parseCycloneDxDocument({ spdxVersion: 'SPDX-2.3', SPDXID: 'SPDXRef-DOCUMENT' }), ValidationError);
  assert.throws(() => parseCycloneDxDocument(JSON.parse(sampleCycloneDxBom({ specVersion: '1.3' }))), ValidationError);
  assert.throws(() => parseCycloneDxDocument(JSON.parse(sampleCycloneDxBom({ specVersion: '2.0' }))), ValidationError);
  assert.throws(() => parseCycloneDxDocument(JSON.parse(sampleCycloneDxBom({ bomFormat: 'SPDX' }))), ValidationError);

  // Reject duplicate bom-ref, dangling dependency refs, self-loops, missing PURL, conflicting hash/version
  assert.throws(
    () =>
      parseCycloneDxDocument(
        JSON.parse(
          sampleCycloneDxBom({
            components: [
              { type: 'library', 'bom-ref': 'dup', name: 'a', purl: 'pkg:npm/a@1.0.0' },
              { type: 'library', 'bom-ref': 'dup', name: 'b', purl: 'pkg:npm/b@1.0.0' },
            ],
            dependencies: [],
          }),
        ),
      ),
    ValidationError,
  );
  assert.throws(
    () =>
      parseCycloneDxDocument(
        JSON.parse(
          sampleCycloneDxBom({
            dependencies: [{ ref: 'checkout-api', dependsOn: ['nonexistent-ref'] }],
          }),
        ),
      ),
    ValidationError,
  );
  assert.throws(
    () =>
      parseCycloneDxDocument(
        JSON.parse(
          sampleCycloneDxBom({
            dependencies: [{ ref: 'pkg-express', dependsOn: ['pkg-express'] }],
          }),
        ),
      ),
    ValidationError,
  );
  assert.throws(
    () =>
      parseCycloneDxDocument(
        JSON.parse(
          sampleCycloneDxBom({
            components: [{ type: 'library', name: 'no-purl-lib', version: '1.0.0' }],
            dependencies: [],
          }),
        ),
      ),
    ValidationError,
  );
  assert.throws(
    () =>
      parseCycloneDxDocument(
        JSON.parse(
          sampleCycloneDxBom({
            components: [{ type: 'library', name: 'lodash', version: '4.17.20', purl: 'pkg:npm/lodash@4.17.21' }],
            dependencies: [],
          }),
        ),
      ),
    ValidationError,
  );
  assert.throws(
    () =>
      parseCycloneDxDocument(
        JSON.parse(
          sampleCycloneDxBom({
            components: [
              {
                type: 'library',
                name: 'lodash',
                purl: `pkg:npm/lodash@4.17.21?checksum=sha256:${SHA256_DEP}`,
                hashes: [{ alg: 'SHA-256', content: SHA256_LIB }],
              },
            ],
            dependencies: [],
          }),
        ),
      ),
    ValidationError,
  );

  // Component overflow rejected rather than truncated
  assert.throws(
    () =>
      parseCycloneDxDocument(
        JSON.parse(
          sampleCycloneDxBom({
            components: Array.from({ length: MAX_CYCLONEDX_COMPONENTS + 1 }, (_, i) => ({
              type: 'library',
              name: `pkg-${i}`,
              purl: `pkg:npm/pkg-${i}@1.0.0`,
            })),
            dependencies: [],
          }),
        ),
      ),
    ValidationError,
  );
});

test('Wave 3.2B.2: end-to-end CycloneDX ingestion, legacy/manual preservation, isolation, lifecycle retries, and zero TWG calls', async (t) => {
  resetSchemaReadinessCacheForTest();
  const memSql = new CycloneDxMemorySql();
  const prepareMock = mock.method(sql, 'prepare', (s: string) => memSql.prepare(s));
  const ddlMock = mock.method(sql, 'executeDDL', (s: string) => memSql.executeDDL(s));
  const twgSpy = mock.method(graph, 'setObjects', async () => ({ success: true, rejected: [] }));
  const kvsMock = mock.method(kvs, 'getSecret', async (k: string) =>
    k === 'sbom:ingestSecret:PROJA' ? 'PROJA.' + 'a'.repeat(48) : undefined,
  );
  const jiraMock = mock.method(api, 'asUser', () => ({
    requestJira: async (routeObj: { value: string }) => {
      const url = routeObj?.value ?? '';
      const allowed = !url.includes('projectKey=PROJB');
      return new Response(
        JSON.stringify({ permissions: { EDIT_ISSUES: { havePermission: allowed } } }),
        { status: 200 },
      );
    },
  }));
  t.after(() => {
    resetSchemaReadinessCacheForTest();
    prepareMock.mock.restore();
    ddlMock.mock.restore();
    twgSpy.mock.restore();
    kvsMock.mock.restore();
    jiraMock.mock.restore();
  });

  // Pre-existing manual edge & quarantined lot hold & legacy lot-402 must NEVER be overwritten or deleted
  await upsertLot(
    { id: 'lot-402', lotCode: 'REL-402', partNumber: '@acme/auth-jwt', partName: 'Legacy Auth', supplierId: 'sup-legacy', firmwareVersion: '1.0.0', status: 'QUARANTINED', unitCount: 10, unitCostUsd: 5 },
    'PROJA',
  );
  await upsertEdge({ sourceId: 'lot-402', targetId: 'asm-manual', relation: 'INSTALLED_IN' }, 'PROJA');

  // Pre-existing manual hold on lodash should survive SBOM ingestion untouched
  const manualQuarantinedLodash = await upsertLotWithIdentity(
    {
      lotCode: 'MANUAL-LODASH-HOLD',
      partNumber: 'lodash',
      partName: 'Manual Quarantine Hold',
      supplierId: 'sup-manual',
      firmwareVersion: '4.17.21',
      status: 'QUARANTINED',
      unitCount: 50,
      unitCostUsd: 20,
    },
    normalizePurlPackageIdentity(`pkg:npm/lodash@4.17.21?checksum=sha256:${SHA256_DEP}`),
    'PROJA',
  );

  const firstRes = await ingestCycloneDxSbom({
    projectKey: 'PROJA',
    actorId: 'acc-lead',
    rawBody: sampleCycloneDxBom(),
  });
  assert.equal(firstRes.status, 'INGESTED');
  assert.equal(firstRes.lifecycleState, 'COMPLETED');
  assert.equal(firstRes.componentCount, 2);
  assert.equal(firstRes.edgeCount, 2);
  assert.equal(twgSpy.mock.callCount(), 0);
  assert.ok(memSql.edges.has('PROJA:lot-402:INSTALLED_IN:asm-manual'));
  assert.equal(memSql.lots.get(manualQuarantinedLodash.lot.id)?.status, 'QUARANTINED');

  // Subsequent SBOM omitting earlier edges never deletes earlier edges or their evidence
  const partialUpdateBom = sampleCycloneDxBom({
    serialNumber: 'urn:uuid:aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
    version: 1,
    components: [
      {
        type: 'library',
        'bom-ref': 'pkg-express',
        name: 'express',
        version: '4.19.2',
        purl: 'pkg:npm/express@4.19.2',
      },
    ],
    dependencies: [{ ref: 'checkout-api', dependsOn: ['pkg-express'] }],
  });
  await ingestCycloneDxSbom({ projectKey: 'PROJA', actorId: 'acc-lead', rawBody: partialUpdateBom });
  assert.ok(memSql.edges.has('PROJA:lot-402:INSTALLED_IN:asm-manual'));
  assert.equal((await listEdgeEvidenceForSbom(firstRes.sbomId, 'PROJA')).length, 2);

  // Edge direction preserves forward blast radius: dep -> INSTALLED_IN -> parent
  const memberships = await listSbomComponentMemberships(firstRes.sbomId, 'PROJA');
  assert.equal(memberships.length, 2);
  const evidence = await listEdgeEvidenceForSbom(firstRes.sbomId, 'PROJA');
  assert.equal(evidence.length, 2);

  // Duplicate COMPLETED SBOM is idempotently skipped without re-ingesting
  const dupRes = await ingestCycloneDxSbom({
    projectKey: 'PROJA',
    actorId: 'acc-lead',
    rawBody: sampleCycloneDxBom(),
  });
  assert.equal(dupRes.status, 'SKIPPED_COMPLETED');

  // Same serialNumber + version with different payload hash fails closed
  await assert.rejects(
    () =>
      ingestCycloneDxSbom({
        projectKey: 'PROJA',
        actorId: 'acc-lead',
        rawBody: sampleCycloneDxBom({
          components: [{ type: 'library', 'bom-ref': 'pkg-a', name: 'lodash', purl: 'pkg:npm/lodash@4.17.21' }],
          dependencies: [],
        }),
      }),
    ValidationError,
  );

  // Cross-project isolation: same CycloneDX ingested cleanly into PROJB
  const projBRes = await ingestCycloneDxSbom({
    projectKey: 'PROJB',
    actorId: 'acc-lead-b',
    rawBody: sampleCycloneDxBom(),
  });
  assert.equal(projBRes.status, 'INGESTED');
  assert.notEqual(projBRes.sbomId, firstRes.sbomId);
  assert.equal((await listSbomComponentMemberships(firstRes.sbomId, 'PROJB')).length, 0);

  // Partial ingestion failure sets PARTIAL lifecycle & retry cleanly completes from PARTIAL -> COMPLETED
  const partialBom = sampleCycloneDxBom({
    serialNumber: 'urn:uuid:11111111-1111-4111-8111-111111111111',
    version: 2,
  });
  memSql.failOnEdgeEvidenceInsertCall = memSql.edgeEvidenceInsertCalls + 1;
  await assert.rejects(
    () => ingestCycloneDxSbom({ projectKey: 'PROJA', actorId: 'acc-lead', rawBody: partialBom }),
    (err: unknown) =>
      err instanceof PartialSbomIngestionError &&
      err.lifecycleState === 'PARTIAL' &&
      err.committedComponents === 2 &&
      err.committedEdges === 0,
  );
  const retried = await ingestCycloneDxSbom({
    projectKey: 'PROJA',
    actorId: 'acc-lead',
    rawBody: partialBom,
  });
  assert.equal(retried.status, 'RETRY_COMPLETED');
  assert.equal(retried.lifecycleState, 'COMPLETED');

  // Pre-write failure (0 committed lots/memberships/edges) sets FAILED lifecycle cleanly
  const failedBom = sampleCycloneDxBom({
    serialNumber: 'urn:uuid:99999999-9999-4999-8999-999999999999',
    version: 1,
  });
  memSql.failOnSupplierUpsertCall = memSql.supplierUpsertCalls + 1;
  await assert.rejects(
    () => ingestCycloneDxSbom({ projectKey: 'PROJA', actorId: 'acc-lead', rawBody: failedBom }),
    (err: unknown) =>
      err instanceof PartialSbomIngestionError &&
      err.lifecycleState === 'FAILED' &&
      err.committedComponents === 0 &&
      err.committedEdges === 0,
  );
  const retriedAfterFailed = await ingestCycloneDxSbom({
    projectKey: 'PROJA',
    actorId: 'acc-lead',
    rawBody: failedBom,
  });
  assert.equal(retriedAfterFailed.status, 'RETRY_COMPLETED');

  // Webhook enforces raw UTF-8 byte limit BEFORE KVS secret lookup, JSON parse, or SQL
  memSql.queryLog = [];
  const kvsBefore = kvsMock.mock.callCount();
  const multiByteOversized = JSON.stringify({
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    padding: 'あ'.repeat(30_000),
  });
  assert.ok(multiByteOversized.length < MAX_SBOM_RAW_BODY_BYTES);
  assert.ok(Buffer.byteLength(multiByteOversized, 'utf8') > MAX_SBOM_RAW_BODY_BYTES);

  const oversizedRes = await ingestSbomWebhook({
    method: 'POST',
    path: '/',
    queryParameters: {},
    headers: { 'x-recalltwin-token': ['PROJA.' + 'a'.repeat(48)] },
    body: multiByteOversized,
  });
  assert.equal(oversizedRes.outputKey, 'bad-request');
  assert.equal(kvsMock.mock.callCount(), kvsBefore);
  assert.equal(memSql.queryLog.length, 0);

  // Webhook CycloneDX + auth checks: valid, cross-project mismatch, GLOBAL reject, SPDX reject
  const validHookBom = sampleCycloneDxBom({
    serialNumber: 'urn:uuid:22222222-2222-4222-8222-222222222222',
    version: 1,
  });
  const okHook = await ingestSbomWebhook({
    method: 'POST',
    path: '/',
    queryParameters: {},
    headers: { 'x-recalltwin-token': ['PROJA.' + 'a'.repeat(48)] },
    body: validHookBom,
  });
  assert.equal(okHook.outputKey, 'ok');

  const mismatchHook = await ingestSbomWebhook({
    method: 'POST',
    path: '/',
    queryParameters: {},
    headers: { 'x-recalltwin-token': ['PROJA.' + 'a'.repeat(48)] },
    body: sampleCycloneDxBom({ projectKey: 'PROJB' }),
  });
  assert.equal(mismatchHook.outputKey, 'unauthorized');

  const spdxHook = await ingestSbomWebhook({
    method: 'POST',
    path: '/',
    queryParameters: {},
    headers: { 'x-recalltwin-token': ['PROJA.' + 'a'.repeat(48)] },
    body: JSON.stringify({ spdxVersion: 'SPDX-2.3', SPDXID: 'SPDXRef-DOCUMENT' }),
  });
  assert.equal(spdxHook.outputKey, 'bad-request');

  // UI resolver entry point enforces actor, project, EDIT_ISSUES permission, and byte limit
  memSql.queryLog = [];
  await assert.rejects(
    () =>
      uiResolverHandler(
        {
          call: { functionKey: 'ingestCycloneDxAction', payload: { rawBody: validHookBom } },
          context: { extension: { project: { key: 'PROJB' } } },
        },
        {},
      ),
    ValidationError,
  );
  await assert.rejects(
    () =>
      uiResolverHandler(
        {
          call: { functionKey: 'ingestCycloneDxAction', payload: { rawBody: multiByteOversized } },
          context: { extension: { project: { key: 'PROJA' } } },
        },
        { principal: { accountId: 'acc-lead' } },
      ),
    ValidationError,
  );
  await assert.rejects(
    () =>
      uiResolverHandler(
        {
          call: { functionKey: 'ingestCycloneDxAction', payload: { rawBody: validHookBom } },
          context: { extension: { project: { key: 'PROJB' } } },
        },
        { principal: { accountId: 'viewer-b' } },
      ),
    ValidationError,
  );
  assert.equal(memSql.queryLog.length, 0);

  const resolverOk = (await uiResolverHandler(
    {
      call: { functionKey: 'ingestCycloneDxAction', payload: { rawBody: validHookBom } },
      context: { extension: { project: { key: 'PROJA' } } },
    },
    { principal: { accountId: 'acc-lead' } },
  )) as { status: string };
  assert.equal(resolverOk.status, 'SKIPPED_COMPLETED');

  // Workspace reset removes PROJA SBOM records while preserving PROJB and legacy lots reset cleanly
  await clearWorkspaceRecords('PROJA');
  assert.equal((await listEdgeEvidenceForSbom(firstRes.sbomId, 'PROJA')).length, 0);
  assert.equal((await listSbomComponentMemberships(projBRes.sbomId, 'PROJB')).length, 2);
  assert.equal(twgSpy.mock.callCount(), 0);
});

test('Wave 3.2B.2.2: parser rejects nested components, services[], serviceRoot dependency targets, and PURL metadata mismatches', () => {
  assert.throws(
    () =>
      parseCycloneDxDocument(
        JSON.parse(
          sampleCycloneDxBom({
            components: [
              {
                type: 'library',
                'bom-ref': 'pkg-parent',
                name: 'express',
                version: '4.19.2',
                purl: 'pkg:npm/express@4.19.2',
                components: [{ type: 'library', name: 'nested-child', purl: 'pkg:npm/lodash@4.17.21' }],
              },
            ],
            dependencies: [],
          }),
        ),
      ),
    /Nested CycloneDX components\[\]\.components\[\]/i,
  );

  assert.throws(
    () =>
      parseCycloneDxDocument(
        JSON.parse(
          sampleCycloneDxBom({
            metadata: {
              component: {
                type: 'application',
                'bom-ref': 'checkout-api',
                name: 'Checkout & Billing API',
                components: [{ type: 'library', name: 'nested-root', purl: 'pkg:npm/lodash@4.17.21' }],
              },
            },
          }),
        ),
      ),
    /Nested CycloneDX metadata\.component\.components\[\]/i,
  );

  assert.throws(
    () =>
      parseCycloneDxDocument(
        JSON.parse(
          sampleCycloneDxBom({
            services: [{ 'bom-ref': 'svc-1', name: 'billing-service' }],
          }),
        ),
      ),
    /services\[\]/i,
  );

  // serviceRoot cannot appear as a dependsOn[] target
  assert.throws(
    () =>
      parseCycloneDxDocument(
        JSON.parse(
          sampleCycloneDxBom({
            dependencies: [{ ref: 'pkg-express', dependsOn: ['checkout-api'] }],
          }),
        ),
      ),
    /root service/i,
  );

  // Component name/group must match PURL coordinates
  assert.throws(
    () =>
      parseCycloneDxDocument(
        JSON.parse(
          sampleCycloneDxBom({
            components: [
              {
                type: 'library',
                'bom-ref': 'pkg-mismatch',
                name: 'react',
                version: '4.19.2',
                purl: 'pkg:npm/express@4.19.2',
              },
            ],
            dependencies: [],
          }),
        ),
      ),
    /conflicts with PURL package identity/i,
  );

  assert.throws(
    () =>
      parseCycloneDxDocument(
        JSON.parse(
          sampleCycloneDxBom({
            components: [
              {
                type: 'library',
                'bom-ref': 'pkg-scope-mismatch',
                group: '@wrongscope',
                name: 'sdk',
                version: '1.0.0',
                purl: 'pkg:npm/%40acme/sdk@1.0.0',
              },
            ],
            dependencies: [],
          }),
        ),
      ),
    /conflicts with PURL namespace/i,
  );

  // Valid scoped name+group matches PURL
  const validScoped = parseCycloneDxDocument(
    JSON.parse(
      sampleCycloneDxBom({
        components: [
          {
            type: 'library',
            'bom-ref': 'pkg-scoped-ok',
            group: '@acme',
            name: 'sdk',
            version: '1.0.0',
            purl: 'pkg:npm/%40acme/sdk@1.0.0',
          },
        ],
        dependencies: [],
      }),
    ),
  );
  assert.equal(validScoped.components[0]?.name, 'sdk');

  // Checksum-pinned versionless non-OCI PURL cannot claim an unverified component version
  assert.throws(
    () =>
      parseCycloneDxDocument(
        JSON.parse(
          sampleCycloneDxBom({
            components: [
              {
                type: 'library',
                'bom-ref': 'pkg-pinned',
                name: 'custom-lib',
                version: '9.9.9',
                purl: `pkg:npm/custom-lib?checksum=sha256:${SHA256_DEP}`,
              },
            ],
            dependencies: [],
          }),
        ),
      ),
    /checksum-pinned PURL omits version/i,
  );

  // OCI SHA-256 component version must agree with OCI PURL digest
  assert.throws(
    () =>
      parseCycloneDxDocument(
        JSON.parse(
          sampleCycloneDxBom({
            components: [
              {
                type: 'container',
                'bom-ref': 'oci-img',
                name: 'worker',
                version: `sha256:${SHA256_DEP}`,
                purl: `pkg:oci/worker@sha256:${SHA256_LIB}`,
              },
            ],
            dependencies: [],
          }),
        ),
      ),
    /digest/i,
  );

  // Dependencies array cap (>100) and distinct edge cap (>150) fail closed
  const compsForCaps = Array.from({ length: 20 }, (_, i) => ({
    type: 'library',
    'bom-ref': `c-${i}`,
    name: `cap-pkg-${i}`,
    version: '1.0.0',
    purl: `pkg:npm/cap-pkg-${i}@1.0.0`,
  }));
  const tooManyDepEntries = Array.from({ length: 101 }, () => ({ ref: 'c-0', dependsOn: [] }));
  assert.throws(
    () =>
      parseCycloneDxDocument(
        JSON.parse(
          sampleCycloneDxBom({
            metadata: undefined,
            components: compsForCaps,
            dependencies: tooManyDepEntries,
          }),
        ),
      ),
    /max limit of 100/,
  );

  // 10 parents (c-0..c-9) each depending on 16 distinct nodes (160 unique edges > 150)
  const edgesOverCap = Array.from({ length: 10 }, (_, p) => ({
    ref: `c-${p}`,
    dependsOn: Array.from({ length: 16 }, (__, t) => `c-${(p + 1 + t) % 20}`),
  }));
  assert.throws(
    () =>
      parseCycloneDxDocument(
        JSON.parse(
          sampleCycloneDxBom({
            metadata: undefined,
            components: compsForCaps,
            dependencies: edgesOverCap,
          }),
        ),
      ),
    /max limit of 150/,
  );
});

test('Wave 3.2B.2.2: shared-prefix isolation, COMPLETED concurrency lock, serial race, manual edge reuse, bearer webhook, and <=180 query budget on 50c/150e BOM', async (t) => {
  resetSchemaReadinessCacheForTest();
  const memSql = new CycloneDxMemorySql();
  const prepareMock = mock.method(sql, 'prepare', (s: string) => memSql.prepare(s));
  const ddlMock = mock.method(sql, 'executeDDL', (s: string) => memSql.executeDDL(s));
  const twgSpy = mock.method(graph, 'setObjects', async () => ({ success: true, rejected: [] }));
  const kvsMock = mock.method(kvs, 'getSecret', async (k: string) => {
    if (k === 'sbom:ingestSecret:PROJA') return 'PROJA.' + 'a'.repeat(48);
    return undefined;
  });
  t.after(() => {
    resetSchemaReadinessCacheForTest();
    prepareMock.mock.restore();
    ddlMock.mock.restore();
    twgSpy.mock.restore();
    kvsMock.mock.restore();
  });

  // 1. Long >16-char shared-prefix project keys do NOT collide on SBOM document IDs or CycloneDX supplier IDs
  const p1 = 'SHARED_PREFIX_ALPHA1';
  const p2 = 'SHARED_PREFIX_ALPHA2';
  const resP1 = await ingestCycloneDxSbom({ projectKey: p1, actorId: 'acc-1', rawBody: sampleCycloneDxBom() });
  const resP2 = await ingestCycloneDxSbom({ projectKey: p2, actorId: 'acc-2', rawBody: sampleCycloneDxBom() });
  assert.equal(resP1.status, 'INGESTED');
  assert.equal(resP2.status, 'INGESTED');
  assert.notEqual(resP1.sbomId, resP2.sbomId);
  assert.equal(memSql.suppliers.size, 2);

  // 2. Concurrent worker cannot downgrade COMPLETED to PARTIAL/FAILED
  const raceBom = sampleCycloneDxBom({
    serialNumber: 'urn:uuid:55555555-5555-4555-8555-555555555555',
    version: 1,
  });
  const origRun = (memSql as unknown as { run: (q: string, p: unknown[]) => { rows: unknown } }).run.bind(memSql);
  let flipCompletedBeforeEdgeFail = true;
  mock.method(
    memSql as unknown as { run: (q: string, p: unknown[]) => { rows: unknown } },
    'run',
    (query: string, params: unknown[]) => {
      if (flipCompletedBeforeEdgeFail && query.startsWith('INSERT INTO rt_edge_evidence')) {
        flipCompletedBeforeEdgeFail = false;
        const sbomId = String(params[3]);
        const existingDoc = memSql.sbomDocs.get(sbomId);
        if (existingDoc) {
          existingDoc.lifecycle_state = 'COMPLETED';
        }
        throw new Error('Simulated late worker failure after sibling COMPLETED');
      }
      return origRun(query, params);
    },
  );
  await assert.rejects(
    () => ingestCycloneDxSbom({ projectKey: 'PROJA', actorId: 'worker-b', rawBody: raceBom }),
    PartialSbomIngestionError,
  );
  const completedInDb = Array.from(memSql.sbomDocs.values()).find(
    (d) => d.project_key === 'PROJA' && d.serial_number === 'urn:uuid:55555555-5555-4555-8555-555555555555',
  );
  assert.equal(completedInDb?.lifecycle_state, 'COMPLETED');

  // 3. Concurrent (serialNumber, bomVersion) insert race with different hash fails closed via uq_rt_sbom_doc_proj_serial
  memSql.beforeSbomDocInsert = () => {
    memSql.sbomDocs.set('sbom-concurrent-winner', {
      id: 'sbom-concurrent-winner',
      project_key: 'PROJA',
      bom_format: 'CycloneDX',
      spec_version: '1.5',
      serial_number: 'urn:uuid:66666666-6666-4666-8666-666666666666',
      bom_version: 3,
      payload_sha256: 'f'.repeat(64),
      lifecycle_state: 'PROCESSING',
      component_count: 1,
      edge_count: 0,
      error_summary: null,
      ingested_by: 'worker-a',
      created_at: new Date().toISOString(),
      updated_at: new Date().toISOString(),
    });
  };
  await assert.rejects(
    () =>
      ingestCycloneDxSbom({
        projectKey: 'PROJA',
        actorId: 'worker-b',
        rawBody: sampleCycloneDxBom({
          serialNumber: 'urn:uuid:66666666-6666-4666-8666-666666666666',
          version: 3,
        }),
      }),
    ValidationError,
  );

  // 4. Same-key manual edge is preserved and gains SBOM evidence cleanly
  const manualLotRes = await upsertLotWithIdentity(
    {
      lotCode: 'MANUAL-PREEDGE',
      partNumber: 'manual-lib',
      partName: 'Manual PreEdge',
      supplierId: 'sup-manual',
      firmwareVersion: '1.0.0',
      status: 'QUARANTINED',
      unitCount: 1,
      unitCostUsd: 1,
    },
    normalizePurlPackageIdentity('pkg:npm/manual-lib@1.0.0'),
    'PROJA',
  );
  const manualParentRes = await upsertLotWithIdentity(
    {
      lotCode: 'MANUAL-PARENT',
      partNumber: 'manual-app',
      partName: 'Manual App',
      supplierId: 'sup-manual',
      firmwareVersion: '1.0.0',
      status: 'CLEARED',
      unitCount: 1,
      unitCostUsd: 1,
    },
    normalizePurlPackageIdentity('pkg:npm/manual-app@1.0.0'),
    'PROJA',
  );
  await upsertEdge(
    { sourceId: manualLotRes.lot.id, targetId: manualParentRes.lot.id, relation: 'INSTALLED_IN' },
    'PROJA',
  );
  const sameEdgeBom = sampleCycloneDxBom({
    metadata: undefined,
    serialNumber: 'urn:uuid:77777777-7777-4777-8777-777777777777',
    version: 1,
    components: [
      { type: 'library', 'bom-ref': 'm-app', name: 'manual-app', version: '1.0.0', purl: 'pkg:npm/manual-app@1.0.0' },
      { type: 'library', 'bom-ref': 'm-lib', name: 'manual-lib', version: '1.0.0', purl: 'pkg:npm/manual-lib@1.0.0' },
    ],
    dependencies: [{ ref: 'm-app', dependsOn: ['m-lib'] }],
  });
  const sameEdgeIngest = await ingestCycloneDxSbom({ projectKey: 'PROJA', actorId: 'acc-1', rawBody: sameEdgeBom });
  assert.equal(sameEdgeIngest.edgeCount, 1);
  assert.equal((await listEdgeEvidenceForSbom(sameEdgeIngest.sbomId, 'PROJA')).length, 1);
  assert.equal(memSql.lots.get(manualLotRes.lot.id)?.status, 'QUARANTINED');

  // 5. Webhook supports Authorization: Bearer <token> and returns 'error' (500) on PARTIAL failure
  const hookBearer = await ingestSbomWebhook({
    method: 'POST',
    path: '/',
    queryParameters: {},
    headers: { authorization: ['Bearer PROJA.' + 'a'.repeat(48)] },
    body: sampleCycloneDxBom({
      serialNumber: 'urn:uuid:88888888-8888-4888-8888-888888888888',
      version: 1,
    }),
  });
  assert.equal(hookBearer.outputKey, 'ok');

  memSql.failOnEdgeEvidenceInsertCall = memSql.edgeEvidenceInsertCalls + 1;
  const hookPartialFail = await ingestSbomWebhook({
    method: 'POST',
    path: '/',
    queryParameters: {},
    headers: { authorization: ['Bearer PROJA.' + 'a'.repeat(48)] },
    body: sampleCycloneDxBom({
      serialNumber: 'urn:uuid:88888888-8888-4888-8888-888888888889',
      version: 1,
    }),
  });
  assert.equal(hookPartialFail.outputKey, 'error');

  // 6. SQL query count measurement for max 50-component / 150-edge CycloneDX BOM (budget <= 180)
  const maxComponents = Array.from({ length: MAX_CYCLONEDX_COMPONENTS }, (_, i) => ({
    type: 'library',
    'bom-ref': `max-pkg-${i}`,
    name: `max-pkg-${i}`,
    version: `1.0.${i}`,
    purl: `pkg:npm/max-pkg-${i}@1.0.${i}`,
  }));
  // 5 root/mid packages (0..4) each depending on 30 components (5..49) = 150 distinct non-self edges
  const maxDeps = Array.from({ length: 5 }, (_, p) => ({
    ref: `max-pkg-${p}`,
    dependsOn: Array.from({ length: 30 }, (_, d) => `max-pkg-${5 + ((p * 7 + d) % 45)}`),
  }));
  const maxBom = sampleCycloneDxBom({
    metadata: undefined,
    serialNumber: 'urn:uuid:90909090-9090-4090-8090-909090909090',
    version: 1,
    components: maxComponents,
    dependencies: maxDeps,
  });
  memSql.queryLog = [];
  const maxResult = await ingestCycloneDxSbom({
    projectKey: 'MAXBUDGET',
    actorId: 'acc-perf',
    rawBody: maxBom,
  });
  const measuredQueries = memSql.queryLog.length;
  assert.equal(maxResult.componentCount, 50);
  assert.equal(maxResult.edgeCount, 150);
  assert.ok(
    measuredQueries <= 180,
    `Expected max 50c/150e SBOM ingestion to stay <= 180 SQL queries, observed ${measuredQueries}`,
  );
  console.info('[RecallTwin Test Metric] 50-component / 150-edge SQL queries:', measuredQueries);
  assert.equal(twgSpy.mock.callCount(), 0);
});

class MigrationMemorySql {
  migrations: Array<{ id: number; name: string; migratedAt: Date }> = [];
  nextMigrationId = 1;
  sbomTableCreated = false;
  serialMaxLen = 255;
  indexes = new Set<string>();
  executedDdls: string[] = [];
  sbomDocs: Array<{
    id: string;
    project_key: string;
    serial_number: string | null;
    bom_version: number;
    payload_sha256: string;
  }> = [];
  sbomComponents: Array<{ membership_key: string; sbom_id: string }> = [];
  edgeEvidence: Array<{ evidence_key: string; sbom_id: string }> = [];
  failCheckpointName: string | null = null;
  mutatingDmlCount = 0;
  useForgeSqlApiErrorWrapper = false;
  useTiDbDropIndexMessage = false;
  beforeAddUniqueKey?: () => Promise<void> | void;
  beforeModifyColumn?: () => Promise<void> | void;
  sbomWriteAttemptCount = 0;
  kvsMap = new Map<string, unknown>();

  mockKvsMethods() {
    const getMock = mock.method(kvs, 'get', async (k: string) => this.kvsMap.get(k));
    const setMock = mock.method(
      kvs,
      'set',
      async (k: string, v: unknown, opts?: { keyPolicy?: string }) => {
        if (opts?.keyPolicy === 'FAIL_IF_EXISTS' && this.kvsMap.has(k)) {
          const err = new Error('Key already exists (FAIL_IF_EXISTS)') as Error & {
            code: string;
            responseDetails: { status: number };
          };
          err.code = 'KEY_ALREADY_EXISTS';
          err.responseDetails = { status: 409 };
          throw err;
        }
        this.kvsMap.set(k, v);
      },
    );
    const delMock = mock.method(kvs, 'delete', async (k: string) => {
      this.kvsMap.delete(k);
    });
    const entityMock = mock.method(kvs, 'entity', (entityName: string) => ({
      get: async (k: string) => this.kvsMap.get(`${entityName}:${k}`),
      set: async (k: string, v: unknown, opts?: { keyPolicy?: string }) => {
        const scopedKey = `${entityName}:${k}`;
        if (opts?.keyPolicy === 'FAIL_IF_EXISTS' && this.kvsMap.has(scopedKey)) {
          const err = new Error('Key already exists (FAIL_IF_EXISTS)') as Error & {
            code: string;
            responseDetails: { status: number };
          };
          err.code = 'KEY_ALREADY_EXISTS';
          err.responseDetails = { status: 409 };
          throw err;
        }
        this.kvsMap.set(scopedKey, v);
      },
      delete: async (k: string) => {
        this.kvsMap.delete(`${entityName}:${k}`);
      },
    }));
    const transactMock = mock.method(kvs, 'transact', () => {
      const ops: Array<() => void> = [];
      const builder = {
        set: (
          key: string,
          value: unknown,
          entity?: {
            entityName: string;
            conditions?: { filters(): Array<{ property: string; condition: string; values: unknown[] }> };
          },
        ) => {
          ops.push(() => {
            const scopedKey = entity ? `${entity.entityName}:${key}` : key;
            if (entity?.conditions) {
              const cur = this.kvsMap.get(scopedKey) as Record<string, unknown> | undefined;
              for (const f of entity.conditions.filters()) {
                if (!cur || cur[f.property] !== f.values[0]) {
                  const err = new Error('CONDITION_FAILED') as Error & { code: string; responseDetails: { status: number } };
                  err.code = 'CONDITION_FAILED';
                  err.responseDetails = { status: 409 };
                  throw err;
                }
              }
            }
            this.kvsMap.set(scopedKey, value);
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
          ops.push(() => {
            const scopedKey = entity ? `${entity.entityName}:${key}` : key;
            if (entity?.conditions) {
              const cur = this.kvsMap.get(scopedKey) as Record<string, unknown> | undefined;
              for (const f of entity.conditions.filters()) {
                if (!cur || cur[f.property] !== f.values[0]) {
                  const err = new Error('CONDITION_FAILED') as Error & { code: string; responseDetails: { status: number } };
                  err.code = 'CONDITION_FAILED';
                  err.responseDetails = { status: 409 };
                  throw err;
                }
              }
            }
            this.kvsMap.delete(scopedKey);
          });
          return builder;
        },
        execute: async () => {
          for (const op of ops) {
            op();
          }
        },
      };
      return builder;
    });
    return {
      restore: () => {
        getMock.mock.restore();
        setMock.mock.restore();
        delMock.mock.restore();
        entityMock.mock.restore();
        transactMock.mock.restore();
      },
    };
  }

  private makeSqlError(
    message: string,
    code: string,
    errno: number,
  ): Error {
    if (this.useForgeSqlApiErrorWrapper) {
      return new ForgeSQLAPIError(
        { status: 400, statusText: 'Bad Request', traceId: 'trace-mig' },
        {
          code: 'SQL_EXECUTION_ERROR',
          message: 'SQL query failed',
          context: { debug: { code, errno, message } },
        },
      );
    }
    const err = new Error(message) as Error & { code: string; errno: number };
    err.code = code;
    err.errno = errno;
    return err;
  }

  seedAppliedUpToV018(): void {
    const preApplied = [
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
    ];
    for (const name of preApplied) {
      this.migrations.push({ id: this.nextMigrationId++, name, migratedAt: new Date() });
    }
    this.sbomTableCreated = true;
    this.serialMaxLen = 255;
    this.indexes.add('uq_rt_sbom_doc_proj_sha');
    this.indexes.add('idx_rt_sbom_doc_proj_serial');
  }

  insertSbomRow(row: {
    id: string;
    project_key: string;
    serial_number: string | null;
    bom_version: number;
    payload_sha256: string;
  }): void {
    if (
      this.sbomDocs.some(
        (d) => d.project_key === row.project_key && d.payload_sha256 === row.payload_sha256,
      )
    ) {
      throw this.makeSqlError('Duplicate payload_sha256', 'ER_DUP_ENTRY', 1062);
    }
    if (
      this.indexes.has('uq_rt_sbom_doc_proj_serial') &&
      row.serial_number !== null &&
      this.sbomDocs.some(
        (d) =>
          d.project_key === row.project_key &&
          d.serial_number === row.serial_number &&
          d.bom_version === row.bom_version,
      )
    ) {
      throw this.makeSqlError('Duplicate entry for uq_rt_sbom_doc_proj_serial', 'ER_DUP_ENTRY', 1062);
    }
    this.sbomDocs.push(row);
  }

  async executeDDL(statement: string): Promise<{ rows: unknown[] }> {
    const q = statement.replace(/\s+/g, ' ').trim();
    if (q.startsWith('CREATE TABLE IF NOT EXISTS __migrations')) {
      return { rows: [] };
    }
    if (q === 'SELECT id, name, migratedAt FROM __migrations;') {
      return { rows: [...this.migrations] };
    }

    this.executedDdls.push(q);

    if (q.startsWith('CREATE TABLE IF NOT EXISTS rt_sbom_documents')) {
      assert.ok(q.includes('serial_number VARCHAR(255) NULL'), 'v016 must preserve original VARCHAR(255)');
      assert.ok(
        q.includes('KEY idx_rt_sbom_doc_proj_serial (project_key, serial_number(128), bom_version)'),
        'v016 must preserve original non-unique serial index',
      );
      assert.ok(!q.includes('uq_rt_sbom_doc_proj_serial'), 'v016 must not be altered in place');
      this.sbomTableCreated = true;
      this.serialMaxLen = 255;
      this.indexes.add('uq_rt_sbom_doc_proj_sha');
      this.indexes.add('idx_rt_sbom_doc_proj_serial');
      return { rows: [] };
    }

    if (q === 'ALTER TABLE rt_sbom_documents MODIFY COLUMN serial_number VARCHAR(150) NULL') {
      if (this.beforeModifyColumn) {
        const hook = this.beforeModifyColumn;
        this.beforeModifyColumn = undefined;
        await hook();
      }
      if (this.sbomDocs.some((d) => d.serial_number !== null && d.serial_number.length > 150)) {
        throw this.makeSqlError('Data too long for column serial_number', 'ER_DATA_TOO_LONG', 1406);
      }
      this.serialMaxLen = 150;
      return { rows: [] };
    }

    if (
      q ===
      'ALTER TABLE rt_sbom_documents ADD UNIQUE KEY uq_rt_sbom_doc_proj_serial (project_key, serial_number, bom_version)'
    ) {
      if (this.beforeAddUniqueKey) {
        const hook = this.beforeAddUniqueKey;
        this.beforeAddUniqueKey = undefined;
        await hook();
      }
      if (this.indexes.has('uq_rt_sbom_doc_proj_serial')) {
        throw this.makeSqlError(
          "Duplicate key name 'uq_rt_sbom_doc_proj_serial'",
          'ER_DUP_KEYNAME',
          1061,
        );
      }
      const seen = new Set<string>();
      for (const row of this.sbomDocs) {
        if (row.serial_number !== null) {
          const k = `${row.project_key}\u0000${row.serial_number}\u0000${row.bom_version}`;
          if (seen.has(k)) {
            throw this.makeSqlError('Duplicate entry for key uq_rt_sbom_doc_proj_serial', 'ER_DUP_ENTRY', 1062);
          }
          seen.add(k);
        }
      }
      this.indexes.add('uq_rt_sbom_doc_proj_serial');
      return { rows: [] };
    }

    if (q === 'ALTER TABLE rt_sbom_documents DROP INDEX idx_rt_sbom_doc_proj_serial') {
      if (!this.indexes.has('idx_rt_sbom_doc_proj_serial')) {
        const dropMsg = this.useTiDbDropIndexMessage
          ? "index idx_rt_sbom_doc_proj_serial doesn't exist"
          : "Can't DROP 'idx_rt_sbom_doc_proj_serial'; check that column/key exists";
        throw this.makeSqlError(
          dropMsg,
          'ER_CANT_DROP_FIELD_OR_KEY',
          1091,
        );
      }
      this.indexes.delete('idx_rt_sbom_doc_proj_serial');
      return { rows: [] };
    }

    return { rows: [] };
  }

  prepare(statement: string) {
    const q = statement.replace(/\s+/g, ' ').trim();
    let params: unknown[] = [];
    const handle = {
      bindParams: (...args: unknown[]) => {
        params = args;
        return handle;
      },
      execute: async (): Promise<{ rows: unknown }> => {
        if (q.startsWith('INSERT INTO __migrations')) {
          const name = String(params[0]);
          if (this.failCheckpointName === name) {
            this.failCheckpointName = null;
            throw new Error(`Simulated checkpoint write failure for ${name}`);
          }
          this.migrations.push({ id: this.nextMigrationId++, name, migratedAt: new Date() });
          return { rows: [] };
        }
        if (q.includes('CHAR_LENGTH(serial_number) > 150')) {
          const rows = this.sbomDocs
            .filter((d) => d.serial_number !== null && d.serial_number.length > 150)
            .map((d) => ({
              id: d.id,
              project_key: d.project_key,
              serial_len: d.serial_number!.length,
            }));
          return { rows };
        }
        if (q.includes('GROUP BY project_key, serial_number, bom_version HAVING COUNT(*) > 1')) {
          const counts = new Map<string, { project_key: string; serial_number: string; bom_version: number; dup_count: number }>();
          for (const d of this.sbomDocs) {
            if (d.serial_number === null) continue;
            const k = `${d.project_key}\u0000${d.serial_number}\u0000${d.bom_version}`;
            const cur = counts.get(k);
            if (cur) {
              cur.dup_count += 1;
            } else {
              counts.set(k, {
                project_key: d.project_key,
                serial_number: d.serial_number,
                bom_version: d.bom_version,
                dup_count: 1,
              });
            }
          }
          return { rows: Array.from(counts.values()).filter((c) => c.dup_count > 1) };
        }
        if (q.includes('FROM rt_sbom_documents WHERE project_key = ? AND payload_sha256 = ?')) {
          const [scope, sha] = params.map(String);
          const found = this.sbomDocs.find((d) => d.project_key === scope && d.payload_sha256 === sha);
          return { rows: found ? [found] : [] };
        }
        if (q.includes('FROM rt_sbom_documents WHERE project_key = ? AND serial_number = ? AND bom_version = ?')) {
          const [scope, serial, ver] = params;
          const found = this.sbomDocs.find(
            (d) =>
              d.project_key === String(scope) &&
              d.serial_number === String(serial) &&
              Number(d.bom_version) === Number(ver),
          );
          return { rows: found ? [found] : [] };
        }
        if (q.startsWith('INSERT INTO rt_sbom_documents')) {
          this.sbomWriteAttemptCount += 1;
          this.mutatingDmlCount += 1;
          const [id, project_key, , serial_number, bom_version, payload_sha256] = params;
          this.insertSbomRow({
            id: String(id),
            project_key: String(project_key),
            serial_number: serial_number === null ? null : String(serial_number),
            bom_version: Number(bom_version),
            payload_sha256: String(payload_sha256),
          });
          return { rows: [] };
        }
        if (q.includes('FROM rt_sbom_documents WHERE id = ? AND project_key = ?')) {
          const [id, scope] = params.map(String);
          const found = this.sbomDocs.find((d) => d.id === id && d.project_key === scope);
          return { rows: found ? [found] : [] };
        }
        if (q.startsWith('UPDATE rt_sbom_documents SET lifecycle_state = ?')) {
          this.mutatingDmlCount += 1;
          const [lifecycle_state, , , , , id, scope] = params;
          const found = this.sbomDocs.find((d) => d.id === String(id) && d.project_key === String(scope));
          if (!found) {
            return {
              rows: { affectedRows: 0, fieldCount: 0, info: 'Rows matched: 0  Changed: 0', insertId: 0, serverStatus: 2, warningStatus: 0 },
            };
          }
          Object.assign(found, { lifecycle_state });
          return {
            rows: { affectedRows: 1, fieldCount: 0, info: 'Rows matched: 1  Changed: 1', insertId: 0, serverStatus: 2, warningStatus: 0 },
          };
        }
        if (q.startsWith('DELETE ') || q.startsWith('UPDATE ') || q.startsWith('INSERT ')) {
          this.mutatingDmlCount += 1;
        }
        return { rows: [] };
      },
    };
    return handle;
  }
}

test('Wave 3.2B.2.4: forward-only v019 SBOM migration covers fresh install, v016 upgrade, non-destructive duplicate halt, checkpoint retry recovery, and record preservation', async (t) => {
  // 1. Fresh install: v016 runs untouched, followed by v019 -> enforces unique serial & nullable serials
  {
    resetSchemaReadinessCacheForTest();
    const migSql = new MigrationMemorySql();
    const ddlMock = mock.method(sql, 'executeDDL', (s: string) => migSql.executeDDL(s));
    const prepMock = mock.method(sql, 'prepare', (s: string) => migSql.prepare(s));
    const kvsHooks = migSql.mockKvsMethods();
    try {
      await ensureSchema();
      assert.equal(migSql.sbomTableCreated, true);
      assert.equal(migSql.serialMaxLen, 150);
      assert.ok(migSql.indexes.has('uq_rt_sbom_doc_proj_sha'));
      assert.ok(migSql.indexes.has('uq_rt_sbom_doc_proj_serial'));
      assert.ok(!migSql.indexes.has('idx_rt_sbom_doc_proj_serial'));

      const v016Idx = migSql.executedDdls.findIndex((s) => s.includes('CREATE TABLE IF NOT EXISTS rt_sbom_documents'));
      const v019Idx = migSql.executedDdls.findIndex((s) => s.includes('ADD UNIQUE KEY uq_rt_sbom_doc_proj_serial'));
      const v019bIdx = migSql.executedDdls.findIndex((s) => s.includes('MODIFY COLUMN serial_number VARCHAR(150)'));
      assert.ok(v016Idx >= 0 && v019Idx > v016Idx && v019bIdx > v019Idx);

      // Multiple nullable serial_number rows allowed; duplicate non-null (project, serial, version) rejected
      migSql.insertSbomRow({ id: 's-null-1', project_key: 'PROJA', serial_number: null, bom_version: 1, payload_sha256: '1'.repeat(64) });
      migSql.insertSbomRow({ id: 's-null-2', project_key: 'PROJA', serial_number: null, bom_version: 1, payload_sha256: '2'.repeat(64) });
      migSql.insertSbomRow({ id: 's-ser-1', project_key: 'PROJA', serial_number: 'urn:uuid:abc', bom_version: 1, payload_sha256: '3'.repeat(64) });
      assert.throws(
        () =>
          migSql.insertSbomRow({
            id: 's-ser-dup',
            project_key: 'PROJA',
            serial_number: 'urn:uuid:abc',
            bom_version: 1,
            payload_sha256: '4'.repeat(64),
          }),
        /ER_DUP_ENTRY|Duplicate/,
      );
      assert.throws(
        () =>
          migSql.insertSbomRow({
            id: 's-sha-dup',
            project_key: 'PROJA',
            serial_number: 'urn:uuid:other',
            bom_version: 2,
            payload_sha256: '3'.repeat(64),
          }),
        /Duplicate payload_sha256/,
      );
    } finally {
      resetSchemaReadinessCacheForTest();
      kvsHooks.restore();
      ddlMock.mock.restore();
      prepMock.mock.restore();
    }
  }

  // 2. Upgrade with v016 already recorded reaches exact same schema and preserves all SBOM records
  {
    resetSchemaReadinessCacheForTest();
    const migSql = new MigrationMemorySql();
    migSql.seedAppliedUpToV018();
    migSql.insertSbomRow({ id: 'sbom-existing-1', project_key: 'PROJA', serial_number: 'urn:uuid:keep-1', bom_version: 1, payload_sha256: 'a'.repeat(64) });
    migSql.insertSbomRow({ id: 'sbom-existing-null', project_key: 'PROJA', serial_number: null, bom_version: 1, payload_sha256: 'b'.repeat(64) });
    migSql.sbomComponents.push({ membership_key: 'm-1', sbom_id: 'sbom-existing-1' });
    migSql.edgeEvidence.push({ evidence_key: 'e-1', sbom_id: 'sbom-existing-1' });

    const ddlMock = mock.method(sql, 'executeDDL', (s: string) => migSql.executeDDL(s));
    const prepMock = mock.method(sql, 'prepare', (s: string) => migSql.prepare(s));
    const kvsHooks = migSql.mockKvsMethods();
    try {
      await ensureSchema();
      assert.ok(!migSql.executedDdls.some((s) => s.includes('CREATE TABLE IF NOT EXISTS rt_sbom_documents')));
      assert.equal(migSql.serialMaxLen, 150);
      assert.ok(migSql.indexes.has('uq_rt_sbom_doc_proj_sha'));
      assert.ok(migSql.indexes.has('uq_rt_sbom_doc_proj_serial'));
      assert.ok(!migSql.indexes.has('idx_rt_sbom_doc_proj_serial'));
      assert.equal(migSql.sbomDocs.length, 2);
      assert.equal(migSql.sbomComponents.length, 1);
      assert.equal(migSql.edgeEvidence.length, 1);
      assert.equal(migSql.mutatingDmlCount, 0);
    } finally {
      resetSchemaReadinessCacheForTest();
      kvsHooks.restore();
      ddlMock.mock.restore();
      prepMock.mock.restore();
    }
  }

  // 3. Existing duplicate (project_key, serial_number, bom_version) or >150-char serial halts non-destructively
  {
    resetSchemaReadinessCacheForTest();
    const migSql = new MigrationMemorySql();
    migSql.seedAppliedUpToV018();
    migSql.insertSbomRow({ id: 'sbom-dup-a', project_key: 'PROJA', serial_number: 'urn:uuid:dup-serial', bom_version: 1, payload_sha256: 'c'.repeat(64) });
    migSql.insertSbomRow({ id: 'sbom-dup-b', project_key: 'PROJA', serial_number: 'urn:uuid:dup-serial', bom_version: 1, payload_sha256: 'd'.repeat(64) });
    migSql.sbomComponents.push({ membership_key: 'm-a', sbom_id: 'sbom-dup-a' }, { membership_key: 'm-b', sbom_id: 'sbom-dup-b' });
    migSql.edgeEvidence.push({ evidence_key: 'e-a', sbom_id: 'sbom-dup-a' });

    const ddlMock = mock.method(sql, 'executeDDL', (s: string) => migSql.executeDDL(s));
    const prepMock = mock.method(sql, 'prepare', (s: string) => migSql.prepare(s));
    const kvsHooks = migSql.mockKvsMethods();
    try {
      await assert.rejects(
        () => ensureSchema(),
        (err: unknown) =>
          err instanceof SbomSchemaMigrationError &&
          err.duplicates.length === 1 &&
          err.duplicates[0]?.projectKey === 'PROJA' &&
          err.duplicates[0]?.serialNumber === 'urn:uuid:dup-serial' &&
          err.duplicates[0]?.count === 2,
      );
      assert.equal(migSql.executedDdls.length, 0);
      assert.equal(migSql.sbomDocs.length, 2);
      assert.equal(migSql.sbomComponents.length, 2);
      assert.equal(migSql.edgeEvidence.length, 1);
      assert.equal(migSql.mutatingDmlCount, 0);
    } finally {
      resetSchemaReadinessCacheForTest();
      kvsHooks.restore();
      ddlMock.mock.restore();
      prepMock.mock.restore();
    }

    // Also verify oversized legacy serial (>150 chars) halts non-destructively before any DDL
    const longSql = new MigrationMemorySql();
    longSql.seedAppliedUpToV018();
    longSql.insertSbomRow({ id: 'sbom-long', project_key: 'PROJA', serial_number: 'x'.repeat(200), bom_version: 1, payload_sha256: 'e'.repeat(64) });
    const ddlMock2 = mock.method(sql, 'executeDDL', (s: string) => longSql.executeDDL(s));
    const prepMock2 = mock.method(sql, 'prepare', (s: string) => longSql.prepare(s));
    const kvsHooks2 = longSql.mockKvsMethods();
    try {
      await assert.rejects(() => ensureSchema(), SbomSchemaMigrationError);
      assert.equal(longSql.executedDdls.length, 0);
      assert.equal(longSql.sbomDocs[0]?.serial_number?.length, 200);
    } finally {
      resetSchemaReadinessCacheForTest();
      kvsHooks2.restore();
      ddlMock2.mock.restore();
      prepMock2.mock.restore();
    }
  }

  // 4. Retry after partial failure (DDL succeeded for v019_sbom_serial_unique, checkpoint failed) recovers safely
  {
    resetSchemaReadinessCacheForTest();
    const migSql = new MigrationMemorySql();
    migSql.seedAppliedUpToV018();
    migSql.failCheckpointName = 'v019_sbom_serial_unique';
    const ddlMock = mock.method(sql, 'executeDDL', (s: string) => migSql.executeDDL(s));
    const prepMock = mock.method(sql, 'prepare', (s: string) => migSql.prepare(s));
    const kvsHooks = migSql.mockKvsMethods();
    t.after(() => {
      resetSchemaReadinessCacheForTest();
      kvsHooks.restore();
      ddlMock.mock.restore();
      prepMock.mock.restore();
    });

    await assert.rejects(() => ensureSchema(), /Simulated checkpoint write failure/);
    assert.ok(migSql.indexes.has('uq_rt_sbom_doc_proj_serial'));
    assert.ok(!migSql.migrations.some((m) => m.name === 'v019_sbom_serial_unique'));

    // Retry handles ER_DUP_KEYNAME (1061) on v019_sbom_serial_unique and completes v019b + v019c
    await ensureSchema();
    assert.ok(migSql.migrations.some((m) => m.name === 'v019_sbom_serial_unique'));
    assert.ok(migSql.migrations.some((m) => m.name === 'v019b_sbom_serial_column'));
    assert.ok(migSql.migrations.some((m) => m.name === 'v019c_sbom_serial_drop_legacy_idx'));
    assert.equal(migSql.serialMaxLen, 150);
    assert.ok(!migSql.indexes.has('idx_rt_sbom_doc_proj_serial'));

    // Re-running once fully recorded performs zero DDL statements
    const ddlCountBefore = migSql.executedDdls.length;
    await ensureSchema();
    assert.equal(migSql.executedDdls.length, ddlCountBefore);
  }
});

test('Wave 3.2B.2.6: v019 triggers on real SBOM entry paths, coordinates isolates via KVS lease, blocks mid-migration writes/races, and recovers every step failure', async (t) => {
  // 1. Existing v016 deployment reaches v019 via real SBOM webhook, resolver, and service entry points (and cold isolate re-verifies SQL)
  {
    resetSchemaReadinessCacheForTest();
    const migSql = new MigrationMemorySql();
    migSql.seedAppliedUpToV018();
    const ddlMock = mock.method(sql, 'executeDDL', (s: string) => migSql.executeDDL(s));
    const prepMock = mock.method(sql, 'prepare', (s: string) => migSql.prepare(s));
    const kvsHooks = migSql.mockKvsMethods();
    const getSecMock = mock.method(kvs, 'getSecret', async (k: string) =>
      k === 'sbom:ingestSecret:PROJA' ? 'PROJA.' + 'a'.repeat(48) : undefined,
    );
    const jiraMock = mock.method(api, 'asUser', () => ({
      requestJira: async () =>
        new Response(JSON.stringify({ permissions: { EDIT_ISSUES: { havePermission: true } } }), { status: 200 }),
    }));
    try {
      // Trigger upgrade solely from ingestSbomWebhook (CycloneDX path) without seedRecallScenario()
      const hookRes = await ingestSbomWebhook({
        method: 'POST',
        path: '/',
        queryParameters: {},
        headers: { 'x-recalltwin-token': ['PROJA.' + 'a'.repeat(48)] },
        body: sampleCycloneDxBom({
          serialNumber: 'urn:uuid:v016-upgrade-hook',
          version: 1,
        }),
      });
      assert.equal(hookRes.outputKey, 'ok');
      assert.ok(migSql.indexes.has('uq_rt_sbom_doc_proj_serial'));
      assert.equal(migSql.serialMaxLen, 150);
      assert.ok(migSql.migrations.some((m) => m.name === 'v019_sbom_serial_unique'));

      // Warm isolate skips migration DDL/list; simulated cold second isolate checks __migrations without duplicating DDL
      const ddlBeforeWarm = migSql.executedDdls.length;
      const resolverRes = (await uiResolverHandler(
        {
          call: {
            functionKey: 'ingestCycloneDxAction',
            payload: { rawBody: sampleCycloneDxBom({ serialNumber: 'urn:uuid:v016-upgrade-hook', version: 1 }) },
          },
          context: { extension: { project: { key: 'PROJA' } } },
        },
        { principal: { accountId: 'acc-lead' } },
      )) as { status: string };
      assert.equal(resolverRes.status, 'SKIPPED_COMPLETED');
      assert.equal(migSql.executedDdls.length, ddlBeforeWarm);

      resetSchemaReadinessCacheForTest();
      const serviceRes = await ingestCycloneDxSbom({
        projectKey: 'PROJA',
        actorId: 'acc-cold-isolate',
        rawBody: sampleCycloneDxBom({ serialNumber: 'urn:uuid:v016-upgrade-hook', version: 1 }),
      });
      assert.equal(serviceRes.status, 'SKIPPED_COMPLETED');
      assert.equal(migSql.executedDdls.length, ddlBeforeWarm);
    } finally {
      resetSchemaReadinessCacheForTest();
      jiraMock.mock.restore();
      getSecMock.mock.restore();
      kvsHooks.restore();
      ddlMock.mock.restore();
      prepMock.mock.restore();
    }
  }

  // 2. Concurrent isolates & active SBOM ingestion attempting to write while v019 holds KVS lease
  {
    resetSchemaReadinessCacheForTest();
    const migSql = new MigrationMemorySql();
    migSql.seedAppliedUpToV018();
    const ddlMock = mock.method(sql, 'executeDDL', (s: string) => migSql.executeDDL(s));
    const prepMock = mock.method(sql, 'prepare', (s: string) => migSql.prepare(s));
    const kvsHooks = migSql.mockKvsMethods();
    try {
      // Simulate another isolate holding the KVS lease indefinitely while ingestion tries to write
      migSql.kvsMap.set('migration-lease:schema:migration:global:lease', {
        owner: 'other-isolate',
        acquiredAt: new Date().toISOString(),
        expiresAtIso: new Date(Date.now() + 60_000).toISOString(),
      });
      await assert.rejects(
        () =>
          ingestCycloneDxSbom({
            projectKey: 'PROJA',
            actorId: 'acc-concurrent',
            rawBody: sampleCycloneDxBom({ serialNumber: 'urn:uuid:blocked-during-lock', version: 1 }),
          }),
        (err: unknown) => err instanceof SbomSchemaMigrationError && err.message.includes('another isolate'),
      );
      assert.equal(migSql.sbomWriteAttemptCount, 0);
      assert.equal(migSql.executedDdls.length, 0);

      // Concurrent isolate migration racing inside ADD UNIQUE KEY: loser sees lock, waits cleanly, runs zero duplicate DDLs or checkpoints
      migSql.kvsMap.clear();
      let releaseDdl!: () => void;
      let enteredDdl!: () => void;
      const ddlEnteredPromise = new Promise<void>((r) => {
        enteredDdl = r;
      });
      const ddlWaitPromise = new Promise<void>((r) => {
        releaseDdl = r;
      });
      migSql.beforeAddUniqueKey = async () => {
        enteredDdl();
        await ddlWaitPromise;
      };

      const isoAPromise = ensureSchema();
      await ddlEnteredPromise;
      // Second simulated cold isolate checks readiness while Isolate A is paused mid-DDL
      resetSchemaReadinessCacheForTest();
      const isoBPromise = ingestCycloneDxSbom({
        projectKey: 'PROJA',
        actorId: 'acc-iso-b',
        rawBody: sampleCycloneDxBom({ serialNumber: 'urn:uuid:concurrent-win', version: 1 }),
      });
      // Release Isolate A so Isolate B observes completed __migrations on poll and succeeds cleanly
      setTimeout(() => releaseDdl(), 20);
      await Promise.all([isoAPromise, isoBPromise]);

      const v019Checkpoints = migSql.migrations.filter((m) => m.name === 'v019_sbom_serial_unique');
      assert.equal(v019Checkpoints.length, 1);
      assert.equal(migSql.executedDdls.filter((d) => d.includes('ADD UNIQUE KEY')).length, 1);
      assert.equal(migSql.sbomDocs.length, 1);
    } finally {
      resetSchemaReadinessCacheForTest();
      kvsHooks.restore();
      ddlMock.mock.restore();
      prepMock.mock.restore();
    }
  }

  // 3. Duplicate inserted between pre-check and ADD UNIQUE KEY fails BEFORE v019b narrows serial_number & blocks ingestion
  {
    resetSchemaReadinessCacheForTest();
    const migSql = new MigrationMemorySql();
    migSql.seedAppliedUpToV018();
    const ddlMock = mock.method(sql, 'executeDDL', (s: string) => migSql.executeDDL(s));
    const prepMock = mock.method(sql, 'prepare', (s: string) => migSql.prepare(s));
    const kvsHooks = migSql.mockKvsMethods();
    try {
      migSql.beforeAddUniqueKey = () => {
        // Pre-deploy unpatched v016 worker inserts conflicting rows after assertSafeForV019SbomSerialMigration
        migSql.sbomDocs.push(
          { id: 'race-1', project_key: 'PROJA', serial_number: 'urn:uuid:toctou', bom_version: 1, payload_sha256: '7'.repeat(64) },
          { id: 'race-2', project_key: 'PROJA', serial_number: 'urn:uuid:toctou', bom_version: 1, payload_sha256: '8'.repeat(64) },
        );
      };

      await assert.rejects(() => ensureSchema(), /Duplicate entry/);
      assert.equal(migSql.serialMaxLen, 255, 'v019b column narrowing must NOT run before v019 unique index succeeds');
      assert.ok(!migSql.migrations.some((m) => m.name === 'v019_sbom_serial_unique'));
      assert.ok(!migSql.migrations.some((m) => m.name === 'v019b_sbom_serial_column'));

      // Incomplete/failed migration blocks ingestion cleanly and stays retryable
      await assert.rejects(
        () =>
          ingestCycloneDxSbom({
            projectKey: 'PROJA',
            actorId: 'acc-after-fail',
            rawBody: sampleCycloneDxBom({ serialNumber: 'urn:uuid:blocked-incomplete', version: 1 }),
          }),
        SbomSchemaMigrationError,
      );
      assert.equal(migSql.sbomWriteAttemptCount, 0);
      assert.equal(migSql.sbomDocs.length, 2);
    } finally {
      resetSchemaReadinessCacheForTest();
      kvsHooks.restore();
      ddlMock.mock.restore();
      prepMock.mock.restore();
    }
  }

  // 4. Long serial (>150 chars) inserted before MODIFY COLUMN fails cleanly without truncation & stays retryable
  {
    resetSchemaReadinessCacheForTest();
    const migSql = new MigrationMemorySql();
    migSql.seedAppliedUpToV018();
    migSql.beforeModifyColumn = () => {
      migSql.sbomDocs.push({
        id: 'late-long',
        project_key: 'PROJA',
        serial_number: 'y'.repeat(190),
        bom_version: 1,
        payload_sha256: '9'.repeat(64),
      });
    };
    const ddlMock = mock.method(sql, 'executeDDL', (s: string) => migSql.executeDDL(s));
    const prepMock = mock.method(sql, 'prepare', (s: string) => migSql.prepare(s));
    const kvsHooks = migSql.mockKvsMethods();
    try {
      await assert.rejects(() => ensureSchema(), /Data too long/);
      assert.equal(migSql.serialMaxLen, 255);
      assert.equal(migSql.sbomDocs[0]?.serial_number?.length, 190);
      assert.ok(migSql.migrations.some((m) => m.name === 'v019_sbom_serial_unique'));
      assert.ok(!migSql.migrations.some((m) => m.name === 'v019b_sbom_serial_column'));
      // Next retry pre-check catches the 190-char row clearly before attempting DDL again
      await assert.rejects(() => ensureSchema(), SbomSchemaMigrationError);
    } finally {
      resetSchemaReadinessCacheForTest();
      kvsHooks.restore();
      ddlMock.mock.restore();
      prepMock.mock.restore();
    }
  }

  // 5. Partial checkpoint failure & retry recovery on ALL 3 v019 steps using ForgeSQLAPIError context.debug + TiDB 1091 msg
  {
    resetSchemaReadinessCacheForTest();
    const migSql = new MigrationMemorySql();
    migSql.seedAppliedUpToV018();
    migSql.useForgeSqlApiErrorWrapper = true;
    migSql.useTiDbDropIndexMessage = true;
    const ddlMock = mock.method(sql, 'executeDDL', (s: string) => migSql.executeDDL(s));
    const prepMock = mock.method(sql, 'prepare', (s: string) => migSql.prepare(s));
    const kvsHooks = migSql.mockKvsMethods();
    t.after(() => {
      resetSchemaReadinessCacheForTest();
      kvsHooks.restore();
      ddlMock.mock.restore();
      prepMock.mock.restore();
    });

    // Fail after v019_sbom_serial_unique DDL
    migSql.failCheckpointName = 'v019_sbom_serial_unique';
    await assert.rejects(() => ensureSchema(), /Simulated checkpoint write failure/);
    assert.ok(migSql.indexes.has('uq_rt_sbom_doc_proj_serial'));

    // Fail after v019b_sbom_serial_column DDL (recovering v019_sbom_serial_unique via ForgeSQLAPIError context.debug 1061)
    migSql.failCheckpointName = 'v019b_sbom_serial_column';
    await assert.rejects(() => ensureSchema(), /Simulated checkpoint write failure/);
    assert.ok(migSql.migrations.some((m) => m.name === 'v019_sbom_serial_unique'));
    assert.equal(migSql.serialMaxLen, 150);

    // Fail after v019c_sbom_serial_drop_legacy_idx DDL
    migSql.failCheckpointName = 'v019c_sbom_serial_drop_legacy_idx';
    await assert.rejects(() => ensureSchema(), /Simulated checkpoint write failure/);
    assert.ok(!migSql.indexes.has('idx_rt_sbom_doc_proj_serial'));

    // Final retry recovers v019c via TiDB 1091 message inside ForgeSQLAPIError context.debug and completes cleanly
    await ensureSchema();
    assert.ok(migSql.migrations.some((m) => m.name === 'v019c_sbom_serial_drop_legacy_idx'));
    const okRes = await ingestCycloneDxSbom({
      projectKey: 'PROJA',
      actorId: 'acc-recovered',
      rawBody: sampleCycloneDxBom({ serialNumber: 'urn:uuid:after-all-retries', version: 1 }),
    });
    assert.equal(okRes.status, 'INGESTED');
  }
});
