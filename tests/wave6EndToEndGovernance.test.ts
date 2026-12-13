import test, { mock } from 'node:test';
import assert from 'node:assert/strict';
import api from '@forge/api';
import { kvs } from '@forge/kvs';
import { sql, UpdateQueryResponse } from '@forge/sql';
import {
  AdvisoryRecord,
  IssueReleaseGateEvaluation,
  PackageFindingRecord,
  PackageIdentityKind,
  PackageIdentityRecord,
  RegistryTrustLevel,
  SbomDocumentRecord,
  VulnerabilityGatePolicy,
} from '../src/domain/types';
import { validateReleaseGateTransition } from '../src/handlers/jiraGovernance';
import {
  checkLotClearanceAction,
  setLotQuarantineAction,
  traceLotBlastRadiusAction,
} from '../src/handlers/rovoActions';
import { uiResolverHandler } from '../src/handlers/uiResolver';
import { ingestCycloneDxSbom, PartialSbomIngestionError } from '../src/services/sbomIngestService';
import { resetSchemaReadinessCacheForTest } from '../src/storage/schema';
import { resolveIssueGatePresentation } from '../static/ui/src/utils/issueGateDisplay';
import {
  buildManualTriagePayload,
  filterAndPaginateFindings,
  resolvePolicyViewState,
} from '../static/ui/src/utils/vulnFindingsView';

const SHA_A = '1'.repeat(64);
const SHA_B = '2'.repeat(64);
const SHA_C = '3'.repeat(64);

class Wave6MemorySql {
  suppliers = new Map<string, Record<string, unknown>>();
  lots = new Map<string, Record<string, unknown>>();
  identities = new Map<string, Record<string, unknown>>();
  assemblies = new Map<string, Record<string, unknown>>();
  edges = new Map<string, Record<string, unknown>>();
  artifacts = new Map<string, Record<string, unknown>>();
  sbomDocs = new Map<string, Record<string, unknown>>();
  sbomComponents = new Map<string, Record<string, unknown>>();
  edgeEvidence = new Map<string, Record<string, unknown>>();
  advisories = new Map<string, Record<string, unknown>>();
  packageFindings = new Map<string, Record<string, unknown>>();
  findingObservations = new Map<string, Record<string, unknown>>();
  audits: Array<Record<string, unknown>> = [];
  failNextObservationInsert = false;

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
    if (query.startsWith('SELECT id, name, tier, region, risk_rating')) {
      const scope = String(params[0]);
      return { rows: Array.from(this.suppliers.values()).filter((r) => r.project_key === scope) };
    }
    if (query.startsWith('SELECT project_key FROM rt_suppliers WHERE id = ?')) {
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

    if (
      query.startsWith(
        'SELECT id, lot_code, part_number, part_name, supplier_id, firmware_version, status, unit_count, unit_cost_usd, project_key FROM rt_component_lots WHERE id = ? AND project_key = ?',
      )
    ) {
      const [id, scope] = params.map(String);
      const r = this.lots.get(id);
      return { rows: r && r.project_key === scope ? [r] : [] };
    }
    if (
      query.startsWith(
        'SELECT id, lot_code, part_number, part_name, supplier_id, firmware_version, status, unit_count, unit_cost_usd FROM rt_component_lots WHERE project_key = ?',
      )
    ) {
      const scope = String(params[0]);
      return { rows: Array.from(this.lots.values()).filter((r) => r.project_key === scope) };
    }
    if (query.startsWith('SELECT id FROM rt_component_lots WHERE project_key = ?')) {
      const [scope, q1, q2] = params.map((p) => String(p).toLowerCase());
      const found = Array.from(this.lots.values()).find(
        (r) => String(r.project_key).toLowerCase() === scope && (String(r.id).toLowerCase() === q1 || String(r.lot_code).toLowerCase() === q2),
      );
      return { rows: found ? [{ id: found.id }] : [] };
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
    if (query.startsWith('UPDATE rt_component_lots SET status = ?')) {
      const [status, id, scope] = params;
      const r = this.lots.get(String(id));
      if (!r || r.project_key !== String(scope)) return this.okUpdate(0);
      r.status = status;
      return this.okUpdate(1);
    }
    if (query.startsWith('UPDATE rt_component_lots SET')) {
      const id = String(params[8]);
      const scope = String(params[9]);
      const r = this.lots.get(id);
      return r && r.project_key === scope ? this.okUpdate(1) : this.okUpdate(0);
    }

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
    if (query.startsWith('SELECT id, name, product_line, regulated_standard, sla_penalty_per_day_usd FROM rt_assemblies WHERE project_key = ?')) {
      const scope = String(params[0]);
      return { rows: Array.from(this.assemblies.values()).filter((r) => r.project_key === scope) };
    }
    if (query.startsWith('INSERT INTO rt_assemblies')) {
      const [id, name, product_line, regulated_standard, sla_penalty_per_day_usd, project_key] = params;
      const key = String(id);
      if (this.assemblies.has(key)) throw this.dupErr(key);
      this.assemblies.set(key, { id: key, name, product_line, regulated_standard, sla_penalty_per_day_usd, project_key });
      return { rows: [] };
    }

    if (query.includes('FROM rt_package_identities WHERE project_key = ? ORDER BY lot_id ASC')) {
      const scope = String(params[0]);
      return { rows: Array.from(this.identities.values()).filter((r) => r.project_key === scope) };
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
    if (query.startsWith('INSERT INTO rt_package_identities')) {
      const [
        lot_id, project_key, identity_kind, artifact_key_sha256, canonical_artifact_identity,
        canonical_purl, raw_purl, ecosystem, namespace, package_name, version_string,
        registry_origin, registry_trust, digest_alg, digest_hex, qualifiers_json, registry_alias,
      ] = params;
      const lotKey = String(lot_id);
      if (this.identities.has(lotKey)) throw this.dupErr(lotKey);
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

    if (query.includes('FROM rt_sbom_documents WHERE project_key = ? ORDER BY updated_at DESC')) {
      const scope = String(params[0]);
      return { rows: Array.from(this.sbomDocs.values()).filter((d) => d.project_key === scope) };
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
      Object.assign(r, { lifecycle_state, component_count, edge_count, error_summary, updated_at });
      return this.okUpdate(1);
    }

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

    if (query.startsWith('SELECT source_id, target_id, relation FROM rt_lot_edges WHERE project_key = ?')) {
      const scope = String(params[0]);
      return { rows: Array.from(this.edges.values()).filter((r) => r.project_key === scope) };
    }
    if (query.startsWith('SELECT project_key FROM rt_lot_edges WHERE edge_key = ?')) {
      const r = this.edges.get(String(params[0]));
      return { rows: r ? [{ project_key: r.project_key }] : [] };
    }
    if (query.startsWith('SELECT edge_key, project_key FROM rt_lot_edges WHERE edge_key IN (')) {
      const keys = new Set(params.map(String));
      return { rows: Array.from(this.edges.values()).filter((r) => keys.has(String(r.edge_key))) };
    }
    if (
      query.startsWith('INSERT INTO rt_lot_edges (edge_key, source_id, target_id, relation, project_key) VALUES (?, ?, ?, ?, ?)') &&
      !query.includes('), (')
    ) {
      const [edge_key, source_id, target_id, relation, project_key] = params;
      const k = String(edge_key);
      if (this.edges.has(k)) throw this.dupErr(k);
      this.edges.set(k, { edge_key: k, source_id, target_id, relation, project_key });
      return { rows: [] };
    }
    if (query.startsWith('INSERT INTO rt_lot_edges (edge_key, source_id, target_id, relation, project_key) VALUES ')) {
      for (let i = 0; i < params.length; i += 5) {
        const [edge_key, source_id, target_id, relation, project_key] = params.slice(i, i + 5);
        const k = String(edge_key);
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
      for (let i = 0; i < params.length; i += 8) {
        const [evidence_key, project_key, edge_key, sbom_id, source_id, target_id, relation, observed_at] = params.slice(i, i + 8);
        const k = String(evidence_key);
        this.edgeEvidence.set(k, { evidence_key: k, project_key, edge_key, sbom_id, source_id, target_id, relation, observed_at });
      }
      return { rows: [] };
    }

    if (query.includes('FROM rt_advisories WHERE id = ? OR (project_key = ? AND primary_id = ?)')) {
      const [id, scope, primaryId, , keyHash] = params.map(String);
      const matches = Array.from(this.advisories.values()).filter(
        (r) =>
          r.id === id ||
          (r.project_key === scope && (r.primary_id === primaryId || r.advisory_key_sha256 === keyHash)),
      );
      return { rows: matches.slice(0, 2) };
    }
    if (query.includes('FROM rt_advisories WHERE id = ? AND project_key = ?')) {
      const [id, scope] = params.map(String);
      const r = this.advisories.get(id);
      return { rows: r && r.project_key === scope ? [r] : [] };
    }
    if (query.includes('FROM rt_advisories WHERE project_key = ? AND id IN (')) {
      const scope = String(params[0]);
      const ids = new Set(params.slice(1).map(String));
      return { rows: Array.from(this.advisories.values()).filter((r) => r.project_key === scope && ids.has(String(r.id))) };
    }
    if (query.includes('FROM rt_advisories WHERE project_key = ? ORDER BY ingested_updated_at DESC')) {
      const scope = String(params[0]);
      return { rows: Array.from(this.advisories.values()).filter((r) => r.project_key === scope) };
    }
    if (query.startsWith('INSERT INTO rt_advisories')) {
      const [
        id, project_key, advisory_key_sha256, source_name, primary_id, source_url, aliases_json,
        primary_severity, cvss_version, cvss_score, cvss_vector, ratings_json, cwes_json,
        summary, description, references_json, recommendation_text, published_at, updated_at, ingested_updated_at,
      ] = params;
      const key = String(id);
      if (this.advisories.has(key)) throw this.dupErr(key);
      this.advisories.set(key, {
        id: key, project_key, advisory_key_sha256, source_name, primary_id, source_url, aliases_json,
        primary_severity, cvss_version, cvss_score, cvss_vector, ratings_json, cwes_json,
        summary, description, references_json, recommendation_text, published_at, updated_at, ingested_updated_at,
      });
      return { rows: [] };
    }
    if (query.startsWith('UPDATE rt_advisories SET')) {
      const [
        source_name, source_url, aliases_json, primary_severity, cvss_version, cvss_score,
        cvss_vector, ratings_json, cwes_json, summary, description, references_json,
        recommendation_text, published_at, updated_at, ingested_updated_at, id, scope,
      ] = params;
      const r = this.advisories.get(String(id));
      if (!r || r.project_key !== String(scope)) return this.okUpdate(0);
      Object.assign(r, {
        source_name,
        ...(source_url !== null ? { source_url } : {}),
        aliases_json,
        primary_severity,
        ...(cvss_version !== null ? { cvss_version } : {}),
        ...(cvss_score !== null ? { cvss_score } : {}),
        ...(cvss_vector !== null ? { cvss_vector } : {}),
        ratings_json,
        cwes_json,
        ...(summary !== null ? { summary } : {}),
        ...(description !== null ? { description } : {}),
        references_json,
        ...(recommendation_text !== null ? { recommendation_text } : {}),
        ...(published_at !== null ? { published_at } : {}),
        ...(updated_at !== null ? { updated_at } : {}),
        ingested_updated_at,
      });
      return this.okUpdate(1);
    }

    if (query.includes('FROM rt_package_findings WHERE id = ? OR (project_key = ? AND lot_id = ? AND advisory_id = ?)')) {
      const [id, scope, lotId, advisoryId] = params.map(String);
      const matches = Array.from(this.packageFindings.values()).filter(
        (r) => r.id === id || (r.project_key === scope && r.lot_id === lotId && r.advisory_id === advisoryId),
      );
      return { rows: matches.slice(0, 2) };
    }
    if (query.includes('FROM rt_package_findings WHERE id = ? AND project_key = ?')) {
      const [id, scope] = params.map(String);
      const r = this.packageFindings.get(id);
      return { rows: r && r.project_key === scope ? [r] : [] };
    }
    if (query.includes('FROM rt_package_findings WHERE id = ? LIMIT 1')) {
      const r = this.packageFindings.get(String(params[0]));
      return { rows: r ? [r] : [] };
    }
    if (query.includes('FROM rt_package_findings WHERE project_key = ? AND lot_id IN (')) {
      const scope = String(params[0]);
      const lotIds = new Set(params.slice(1).map(String));
      return { rows: Array.from(this.packageFindings.values()).filter((r) => r.project_key === scope && lotIds.has(String(r.lot_id))) };
    }
    if (query.includes('FROM rt_package_findings WHERE project_key = ? ORDER BY updated_at DESC')) {
      const scope = String(params[0]);
      return { rows: Array.from(this.packageFindings.values()).filter((r) => r.project_key === scope) };
    }
    if (query.startsWith('INSERT INTO rt_package_findings')) {
      const [
        id, project_key, lot_id, advisory_id, applicability_status, match_confidence, evidence_source,
        analysis_state, analysis_justification, analysis_detail, affected_range_raw, fixed_version,
        fix_provenance, recommended_upgrade, source_sbom_id, created_by, updated_by, created_at, updated_at,
      ] = params;
      const key = String(id);
      if (this.packageFindings.has(key)) throw this.dupErr(key);
      this.packageFindings.set(key, {
        id: key, project_key, lot_id, advisory_id, applicability_status, match_confidence, evidence_source,
        analysis_state, analysis_justification, analysis_detail, affected_range_raw, fixed_version,
        fix_provenance, recommended_upgrade, source_sbom_id, created_by, updated_by, created_at, updated_at,
      });
      return { rows: [] };
    }
    if (query.startsWith("UPDATE rt_package_findings SET applicability_status = ?, evidence_source = 'MANUAL_TRIAGE'")) {
      const [applicability_status, fixed_version, fix_provenance, recommended_upgrade, analysis_detail, updated_by, updated_at, id, scope] = params;
      const r = this.packageFindings.get(String(id));
      if (!r || r.project_key !== String(scope)) return this.okUpdate(0);
      Object.assign(r, {
        applicability_status,
        evidence_source: 'MANUAL_TRIAGE',
        fixed_version,
        fix_provenance,
        recommended_upgrade,
        analysis_detail,
        updated_by,
        updated_at,
      });
      return this.okUpdate(1);
    }
    if (query.startsWith('UPDATE rt_package_findings SET source_sbom_id = ?')) {
      const [source_sbom_id, updated_at, id, scope] = params;
      const r = this.packageFindings.get(String(id));
      if (!r || r.project_key !== String(scope) || r.evidence_source !== 'MANUAL_TRIAGE') return this.okUpdate(0);
      Object.assign(r, { source_sbom_id, updated_at });
      return this.okUpdate(1);
    }
    if (query.startsWith('UPDATE rt_package_findings SET applicability_status = ?')) {
      const [
        applicability_status, match_confidence, evidence_source, analysis_state, analysis_justification,
        analysis_detail, affected_range_raw, fixed_version, fix_provenance, recommended_upgrade,
        source_sbom_id, updated_by, updated_at, id, scope,
      ] = params;
      const r = this.packageFindings.get(String(id));
      if (!r || r.project_key !== String(scope)) return this.okUpdate(0);
      if (query.includes("evidence_source <> 'MANUAL_TRIAGE'") && r.evidence_source === 'MANUAL_TRIAGE') {
        return this.okUpdate(0);
      }
      Object.assign(r, {
        applicability_status, match_confidence, evidence_source, analysis_state, analysis_justification,
        analysis_detail, affected_range_raw, fixed_version, fix_provenance, recommended_upgrade,
        ...(source_sbom_id !== null ? { source_sbom_id } : {}),
        updated_by, updated_at,
      });
      return this.okUpdate(1);
    }

    if (query.includes('FROM rt_finding_observations WHERE observation_key IN (')) {
      const keys = new Set(params.map(String));
      return { rows: Array.from(this.findingObservations.values()).filter((r) => keys.has(String(r.observation_key))) };
    }
    if (query.includes('FROM rt_finding_observations WHERE project_key = ? ORDER BY observed_at DESC')) {
      const scope = String(params[0]);
      return { rows: Array.from(this.findingObservations.values()).filter((r) => r.project_key === scope) };
    }
    if (query.startsWith('INSERT INTO rt_finding_observations')) {
      if (this.failNextObservationInsert) {
        this.failNextObservationInsert = false;
        throw new Error('Simulated SQL failure persisting finding observations');
      }
      for (let i = 0; i < params.length; i += 13) {
        const [
          observation_key, project_key, finding_id, sbom_id, lot_id, advisory_id,
          applicability_status, match_confidence, analysis_state, affected_range_raw,
          fixed_version, fix_provenance, observed_at,
        ] = params.slice(i, i + 13);
        const k = String(observation_key);
        this.findingObservations.set(k, {
          observation_key: k, project_key, finding_id, sbom_id, lot_id, advisory_id,
          applicability_status, match_confidence, analysis_state, affected_range_raw,
          fixed_version, fix_provenance, observed_at,
        });
      }
      return { rows: [] };
    }

    if (query.startsWith('SELECT id, kind, external_key, title')) {
      const scope = String(params[0]);
      return { rows: Array.from(this.artifacts.values()).filter((r) => r.project_key === scope) };
    }
    if (query.startsWith('SELECT id FROM rt_linked_artifacts WHERE project_key = ?')) {
      const [scope, q1, q2] = params.map((p) => String(p).toLowerCase());
      const matches = Array.from(this.artifacts.values()).filter(
        (r) => String(r.project_key).toLowerCase() === scope && (String(r.id).toLowerCase() === q1 || String(r.external_key).toLowerCase() === q2),
      );
      return { rows: matches.length === 1 ? [{ id: matches[0].id }] : [] };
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
    if (query.startsWith('UPDATE rt_linked_artifacts SET')) {
      const [kind, external_key, title, owner_account_id, owner_name, status, url, id, scope] = params;
      const r = this.artifacts.get(String(id));
      if (!r || r.project_key !== String(scope)) return this.okUpdate(0);
      Object.assign(r, { kind, external_key, title, owner_account_id, owner_name, status, url });
      return this.okUpdate(1);
    }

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

function setupWave6Env(permsByProject: Record<string, Record<string, boolean>>, jiraIssues: Record<string, { projectKey: string; summary: string }>) {
  const db = new Wave6MemorySql();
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
  mock.method(kvs, 'getSecret', async (k: string) => kvsStore.get(k) ?? null);
  mock.method(kvs, 'setSecret', async (k: string, v: unknown) => {
    kvsStore.set(k, v);
  });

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
      if (path.startsWith('/rest/api/3/issue/') && !path.includes('/comment') && !path.includes('/assignee')) {
        const key = path.split('/rest/api/3/issue/')[1]?.split('?')[0]?.toUpperCase() ?? '';
        const issue = jiraIssues[key];
        if (!issue) return { ok: false, status: 404, json: async () => ({}) };
        return {
          ok: true,
          status: 200,
          json: async () => ({
            key,
            fields: {
              summary: issue.summary,
              status: { name: 'In Progress' },
              project: { key: issue.projectKey },
            },
          }),
        };
      }
      if (path.includes('/comment')) {
        return { ok: true, status: 201, json: async () => ({ id: 'cmt-1' }) };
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
      return { ok: false, status: 404, json: async () => ({}) };
    },
  }));

  return { db, kvsStore };
}

test('Wave 6 E2E Journeys A-E & H: SBOM import -> identity -> findings -> policy -> Jira gate, Dashboard, Issue Panel & Rovo consistency', async (t) => {
  resetSchemaReadinessCacheForTest();
  const { db, kvsStore } = setupWave6Env(
    {
      PROJA: { BROWSE_PROJECTS: true, EDIT_ISSUES: true },
      PROJB: { BROWSE_PROJECTS: false, EDIT_ISSUES: false },
    },
    {
      'PROJA-101': { projectKey: 'PROJA', summary: 'Release @acme/app-core' },
      'PROJA-102': { projectKey: 'PROJA', summary: 'Release @acme/gateway-sdk' },
      'PROJA-103': { projectKey: 'PROJA', summary: 'Release unknown-ecosystem component' },
      'PROJA-105': { projectKey: 'PROJA', summary: 'Deep dependency chain gate' },
      'PROJA-106': { projectKey: 'PROJA', summary: 'Broken edge link gate' },
    },
  );
  t.after(() => mock.restoreAll());

  // Journey A: Healthy SBOM (unaffected CVE -> NOT_AFFECTED -> Cleared across Jira, Dashboard, Issue Panel, Rovo)
  const healthyBom = JSON.stringify({
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    serialNumber: 'urn:uuid:w6-healthy-1',
    version: 1,
    metadata: {
      component: { 'bom-ref': 'svc-web', type: 'application', name: 'web-portal', version: '1.0.0' },
    },
    components: [
      {
        'bom-ref': 'comp-app',
        type: 'library',
        name: 'app-core',
        group: '@acme',
        version: '2.0.0',
        purl: 'pkg:npm/%40acme/app-core@2.0.0',
        hashes: [{ alg: 'SHA-256', content: SHA_A }],
      },
    ],
    dependencies: [{ ref: 'svc-web', dependsOn: ['comp-app'] }],
    vulnerabilities: [
      {
        id: 'CVE-2026-1000',
        source: { name: 'NVD' },
        ratings: [{ method: 'CVSSv31', score: 9.1, severity: 'critical' }],
        affects: [{ ref: 'comp-app', versions: [{ range: 'vers:npm/<2.0.0', status: 'affected' }, { version: '2.0.0', status: 'unaffected' }] }],
      },
    ],
  });

  const ingestHealthy = (await uiResolverHandler(
    {
      call: { functionKey: 'ingestCycloneDxAction', payload: { rawBody: healthyBom } },
      context: { extension: { project: { key: 'PROJA' } } },
    },
    { principal: { accountId: 'lead-a' } },
  )) as { status: string; lifecycleState: string; createdLotIds: string[] };
  assert.equal(ingestHealthy.status, 'INGESTED');
  assert.equal(ingestHealthy.lifecycleState, 'COMPLETED');
  const healthyLotId = ingestHealthy.createdLotIds[0];

  await uiResolverHandler(
    {
      call: { functionKey: 'linkIssueToLotAction', payload: { lotId: healthyLotId, issueKey: 'PROJA-101' } },
      context: { extension: { project: { key: 'PROJA' }, issue: { key: 'PROJA-101' } } },
    },
    { principal: { accountId: 'lead-a' } },
  );

  const healthyDash = (await uiResolverHandler(
    {
      call: { functionKey: 'getDashboardState', payload: {} },
      context: { extension: { project: { key: 'PROJA' }, issue: { key: 'PROJA-101' } } },
    },
    { principal: { accountId: 'lead-a' } },
  )) as {
    packageIdentities: PackageIdentityRecord[];
    sbomDocuments: SbomDocumentRecord[];
    packageFindings: PackageFindingRecord[];
    releaseGateEvaluation?: IssueReleaseGateEvaluation;
  };
  assert.equal(healthyDash.packageIdentities[0].canonicalPurl, 'pkg:npm/%40acme/app-core@2.0.0');
  assert.equal(healthyDash.packageFindings[0].applicabilityStatus, 'NOT_AFFECTED');
  assert.equal(healthyDash.releaseGateEvaluation?.status, 'CLEARED');
  assert.equal(resolveIssueGatePresentation(healthyDash.releaseGateEvaluation).badgeLabel, 'Cleared');

  const healthyGate = await validateReleaseGateTransition({
    issue: { key: 'PROJA-101', fields: { summary: 'Release @acme/app-core', project: { key: 'PROJA' } } },
  });
  const healthyRovo = (await checkLotClearanceAction({
    input: { issueKey: 'PROJA-101', projectKey: 'PROJA' },
    context: { extension: { project: { key: 'PROJA' } } },
  })) as { success: boolean; data: { cleared: boolean } };
  assert.equal(healthyGate.result, true);
  assert.equal(healthyRovo.data.cleared, true);

  // Journey B + C: Vulnerable child dep (CRITICAL AFFECTED) + Unknown ecosystem (hex UNKNOWN)
  const vulnBom = JSON.stringify({
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    serialNumber: 'urn:uuid:w6-vuln-1',
    version: 1,
    components: [
      {
        'bom-ref': 'comp-gateway',
        type: 'library',
        name: 'gateway-sdk',
        group: '@acme',
        version: '3.0.0',
        purl: 'pkg:npm/%40acme/gateway-sdk@3.0.0',
        hashes: [{ alg: 'SHA-256', content: SHA_B }],
      },
      {
        'bom-ref': 'comp-child-vuln',
        type: 'library',
        name: 'json-parser',
        version: '1.2.0',
        purl: 'pkg:npm/json-parser@1.2.0',
        hashes: [{ alg: 'SHA-256', content: SHA_C }],
      },
      {
        'bom-ref': 'comp-hex',
        type: 'library',
        name: 'plug',
        version: '1.14.0',
        purl: 'pkg:hex/plug@1.14.0',
      },
    ],
    dependencies: [
      { ref: 'comp-gateway', dependsOn: ['comp-child-vuln', 'comp-hex'] },
    ],
    vulnerabilities: [
      {
        id: 'CVE-2026-8001',
        source: { name: 'NVD' },
        ratings: [{ method: 'CVSSv31', score: 9.8, severity: 'critical' }],
        recommendation: 'Upgrade json-parser to 1.5.0',
        affects: [
          {
            ref: 'comp-child-vuln',
            versions: [
              { range: 'vers:npm/>=1.0.0|<1.5.0', status: 'affected' },
              { version: '1.5.0', status: 'unaffected' },
            ],
          },
        ],
      },
      {
        id: 'CVE-2026-8002',
        source: { name: 'OSV' },
        affects: [{ ref: 'comp-hex', versions: [{ range: 'vers:hex/<1.15.0', status: 'affected' }] }],
      },
    ],
  });

  const ingestVuln = (await uiResolverHandler(
    {
      call: { functionKey: 'ingestCycloneDxAction', payload: { rawBody: vulnBom } },
      context: { extension: { project: { key: 'PROJA' } } },
    },
    { principal: { accountId: 'lead-a' } },
  )) as { createdLotIds: string[] };
  const gatewayLotId = ingestVuln.createdLotIds[0];
  const childLotId = ingestVuln.createdLotIds[1];
  const hexLotId = ingestVuln.createdLotIds[2];

  await uiResolverHandler(
    {
      call: { functionKey: 'linkIssueToLotAction', payload: { lotId: gatewayLotId, issueKey: 'PROJA-102' } },
      context: { extension: { project: { key: 'PROJA' }, issue: { key: 'PROJA-102' } } },
    },
    { principal: { accountId: 'lead-a' } },
  );
  await uiResolverHandler(
    {
      call: { functionKey: 'linkIssueToLotAction', payload: { lotId: hexLotId, issueKey: 'PROJA-103' } },
      context: { extension: { project: { key: 'PROJA' }, issue: { key: 'PROJA-103' } } },
    },
    { principal: { accountId: 'lead-a' } },
  );

  // Under default ADVISORY_WARNING, PROJA-102 clears with non-blocking warnings & counts
  const advisoryDash = (await uiResolverHandler(
    {
      call: { functionKey: 'getDashboardState', payload: {} },
      context: { extension: { project: { key: 'PROJA' }, issue: { key: 'PROJA-102' } } },
    },
    { principal: { accountId: 'lead-a' } },
  )) as {
    advisories: AdvisoryRecord[];
    packageFindings: PackageFindingRecord[];
    releaseGateEvaluation?: IssueReleaseGateEvaluation;
    vulnerabilityPolicy?: VulnerabilityGatePolicy;
  };
  assert.equal(advisoryDash.vulnerabilityPolicy?.mode, 'ADVISORY_WARNING');
  assert.equal(advisoryDash.releaseGateEvaluation?.status, 'CLEARED');
  assert.equal(advisoryDash.releaseGateEvaluation?.vulnerabilityCounts.affected, 1);
  assert.equal(advisoryDash.releaseGateEvaluation?.vulnerabilityCounts.unknown, 1);
  assert.ok((advisoryDash.releaseGateEvaluation?.warnings.length ?? 0) >= 1);

  const hexFinding = advisoryDash.packageFindings.find((f) => f.lotId === hexLotId)!;
  const childFinding = advisoryDash.packageFindings.find((f) => f.lotId === childLotId)!;
  assert.equal(hexFinding.applicabilityStatus, 'UNKNOWN');
  assert.equal(childFinding.applicabilityStatus, 'AFFECTED');
  assert.equal(childFinding.fixedVersion, '1.5.0');
  assert.equal(childFinding.fixProvenance, 'VERIFIED_ADVISORY_FIELD');

  // Enable ENFORCE_POLICY (blocking CRITICAL only, blockOnUnknownApplicability=false)
  await uiResolverHandler(
    {
      call: {
        functionKey: 'setVulnerabilityPolicyAction',
        payload: {
          policy: {
            mode: 'ENFORCE_POLICY',
            blockOnAffectedSeverities: ['CRITICAL'],
            blockOnUnknownApplicability: false,
          },
        },
      },
      context: { extension: { project: { key: 'PROJA' } } },
    },
    { principal: { accountId: 'lead-a' } },
  );

  // PROJA-102 is blocked by transitive child CVE-2026-8001 across Jira, Rovo, Dashboard
  const enforcedGate102 = await validateReleaseGateTransition({
    issue: { key: 'PROJA-102', fields: { summary: 'Release @acme/gateway-sdk', project: { key: 'PROJA' } } },
  });
  const enforcedRovo102 = (await checkLotClearanceAction({
    input: { issueKey: 'PROJA-102', projectKey: 'PROJA' },
    context: { extension: { project: { key: 'PROJA' } } },
  })) as { data: { cleared: boolean; blockedByPolicy?: boolean } };
  const enforcedDash102 = (await uiResolverHandler(
    {
      call: { functionKey: 'getDashboardState', payload: {} },
      context: { extension: { project: { key: 'PROJA' }, issue: { key: 'PROJA-102' } } },
    },
    { principal: { accountId: 'lead-a' } },
  )) as { releaseGateEvaluation?: IssueReleaseGateEvaluation };
  assert.equal(enforcedGate102.result, false);
  assert.equal(enforcedRovo102.data.cleared, false);
  assert.equal(enforcedRovo102.data.blockedByPolicy, true);
  assert.equal(enforcedDash102.releaseGateEvaluation?.status, 'BLOCKED');
  assert.equal(resolveIssueGatePresentation(enforcedDash102.releaseGateEvaluation).badgeLabel, 'Blocked');

  // Journey C: PROJA-103 (UNKNOWN only) passes while blockOnUnknownApplicability=false, blocks when enabled
  const unknownAllowedGate = await validateReleaseGateTransition({
    issue: { key: 'PROJA-103', fields: { summary: 'Release plug', project: { key: 'PROJA' } } },
  });
  assert.equal(unknownAllowedGate.result, true);

  await uiResolverHandler(
    {
      call: {
        functionKey: 'setVulnerabilityPolicyAction',
        payload: {
          policy: {
            mode: 'ENFORCE_POLICY',
            blockOnAffectedSeverities: ['CRITICAL'],
            blockOnUnknownApplicability: true,
          },
        },
      },
      context: { extension: { project: { key: 'PROJA' } } },
    },
    { principal: { accountId: 'lead-a' } },
  );
  const unknownBlockedGate = await validateReleaseGateTransition({
    issue: { key: 'PROJA-103', fields: { summary: 'Release plug', project: { key: 'PROJA' } } },
  });
  const unknownBlockedRovo = (await checkLotClearanceAction({
    input: { issueKey: 'PROJA-103', projectKey: 'PROJA' },
    context: { extension: { project: { key: 'PROJA' } } },
  })) as { data: { cleared: boolean; blockedByPolicy?: boolean } };
  const unknownBlockedDash = (await uiResolverHandler(
    {
      call: { functionKey: 'getDashboardState', payload: {} },
      context: { extension: { project: { key: 'PROJA' }, issue: { key: 'PROJA-103' } } },
    },
    { principal: { accountId: 'lead-a' } },
  )) as { releaseGateEvaluation?: IssueReleaseGateEvaluation };
  assert.equal(unknownBlockedGate.result, false);
  assert.equal(unknownBlockedRovo.data.cleared, false);
  assert.equal(unknownBlockedRovo.data.blockedByPolicy, true);
  assert.equal(unknownBlockedDash.releaseGateEvaluation?.status, 'BLOCKED');

  // Manual triage clears PROJA-102 CVEs and preserves provenance rules
  const triagePayload = buildManualTriagePayload({
    findingId: childFinding.id,
    applicabilityStatus: 'NOT_AFFECTED',
    recommendedUpgrade: 'Upgrade when ready to >=1.5.0',
    analysisDetail: 'Vulnerable code path stripped from bundle',
  });
  await uiResolverHandler(
    {
      call: { functionKey: 'triageFindingAction', payload: triagePayload },
      context: { extension: { project: { key: 'PROJA' } } },
    },
    { principal: { accountId: 'lead-a' } },
  );
  await uiResolverHandler(
    {
      call: {
        functionKey: 'triageFindingAction',
        payload: buildManualTriagePayload({
          findingId: hexFinding.id,
          applicabilityStatus: 'NOT_AFFECTED',
          recommendedUpgrade: '',
          analysisDetail: 'Hex plug router not deployed in runtime',
        }),
      },
      context: { extension: { project: { key: 'PROJA' } } },
    },
    { principal: { accountId: 'lead-a' } },
  );
  const afterTriageGate = await validateReleaseGateTransition({
    issue: { key: 'PROJA-102', fields: { summary: 'Release @acme/gateway-sdk', project: { key: 'PROJA' } } },
  });
  assert.equal(afterTriageGate.result, true);

  // Journey D: Manual quarantine overrides ADVISORY_WARNING and cleared vulnerabilities
  await uiResolverHandler(
    {
      call: {
        functionKey: 'setVulnerabilityPolicyAction',
        payload: { policy: { mode: 'ADVISORY_WARNING', blockOnAffectedSeverities: ['CRITICAL'], blockOnUnknownApplicability: false } },
      },
      context: { extension: { project: { key: 'PROJA' } } },
    },
    { principal: { accountId: 'lead-a' } },
  );
  await setLotQuarantineAction(
    {
      input: { lotId: childLotId, status: 'QUARANTINED', reason: 'Manual security hold' },
      context: { extension: { project: { key: 'PROJA' } } },
    },
    { principal: { accountId: 'lead-a' } },
  );
  const manualHoldGate = await validateReleaseGateTransition({
    issue: { key: 'PROJA-102', fields: { summary: 'Release @acme/gateway-sdk', project: { key: 'PROJA' } } },
  });
  const manualHoldRovo = (await checkLotClearanceAction({
    input: { issueKey: 'PROJA-102', projectKey: 'PROJA' },
    context: { extension: { project: { key: 'PROJA' } } },
  })) as { data: { cleared: boolean; blockedLots: unknown[] } };
  const manualHoldDash = (await uiResolverHandler(
    {
      call: { functionKey: 'getDashboardState', payload: {} },
      context: { extension: { project: { key: 'PROJA' }, issue: { key: 'PROJA-102' } } },
    },
    { principal: { accountId: 'lead-a' } },
  )) as { releaseGateEvaluation?: IssueReleaseGateEvaluation };
  assert.equal(manualHoldGate.result, false);
  assert.equal(manualHoldRovo.data.cleared, false);
  assert.ok(manualHoldRovo.data.blockedLots.length >= 1);
  assert.equal(manualHoldDash.releaseGateEvaluation?.status, 'BLOCKED');

  // Journey H (corrupt/unavailable policy fail-closed consistency)
  kvsStore.set('policy:vulngate:PROJA', { mode: 'INVALID_BROKEN_MODE' });
  const corruptGate = await validateReleaseGateTransition({
    issue: { key: 'PROJA-101', fields: { summary: 'Release @acme/app-core', project: { key: 'PROJA' } } },
  });
  const corruptRovoClear = (await checkLotClearanceAction({
    input: { issueKey: 'PROJA-101', projectKey: 'PROJA' },
    context: { extension: { project: { key: 'PROJA' } } },
  })) as { success: boolean };
  const corruptRovoTrace = (await traceLotBlastRadiusAction({
    input: { targetId: healthyLotId, projectKey: 'PROJA' },
    context: { extension: { project: { key: 'PROJA' } } },
  })) as { success: boolean; message: string; data: { vulnerabilityPolicy?: { policyCorrupt?: boolean } } };
  const corruptDash = (await uiResolverHandler(
    {
      call: { functionKey: 'getDashboardState', payload: {} },
      context: { extension: { project: { key: 'PROJA' }, issue: { key: 'PROJA-101' } } },
    },
    { principal: { accountId: 'lead-a' } },
  )) as {
    vulnerabilityPolicyCorrupt?: boolean;
    vulnerabilityPolicyError?: string;
    vulnerabilityPolicy?: VulnerabilityGatePolicy;
    releaseGateEvaluation?: IssueReleaseGateEvaluation;
  };
  assert.equal(corruptGate.result, false);
  assert.equal(corruptRovoClear.success, false);
  assert.equal(corruptRovoTrace.success, true);
  assert.match(corruptRovoTrace.message, /POLICY CORRUPT/i);
  assert.equal(corruptDash.vulnerabilityPolicyCorrupt, true);
  assert.equal(corruptDash.releaseGateEvaluation?.status, 'BLOCKED');
  assert.equal(resolveIssueGatePresentation(corruptDash.releaseGateEvaluation).badgeLabel, 'Blocked');
  assert.equal(
    resolvePolicyViewState({
      vulnerabilityPolicy: corruptDash.vulnerabilityPolicy,
      vulnerabilityPolicyCorrupt: corruptDash.vulnerabilityPolicyCorrupt,
      vulnerabilityPolicyError: corruptDash.vulnerabilityPolicyError,
    }).status,
    'CORRUPT',
  );
  assert.equal(resolveIssueGatePresentation(undefined).badgeLabel, 'Status unavailable');

  // Restore clean advisory policy before Journey E
  kvsStore.set('policy:vulngate:PROJA', {
    mode: 'ADVISORY_WARNING',
    blockOnAffectedSeverities: ['CRITICAL'],
    blockOnUnknownApplicability: false,
  });

  // Journey E1: Truncated deep dependency chain (>4 hops) fails closed across Jira, Rovo, Dashboard
  db.suppliers.set('sup-chain', {
    id: 'sup-chain', name: 'Chain Reg', tier: 'TIER_1', region: 'us', risk_rating: 10, backup_supplier_id: null, max_weekly_capacity_units: 100, project_key: 'PROJA',
  });
  let prevNode = '';
  for (let i = 0; i <= 5; i += 1) {
    const id = `lot-chain-${i}`;
    db.lots.set(id, {
      id, lot_code: `REL-CHAIN-${i}`, part_number: `chain-${i}`, part_name: `Chain ${i}`,
      supplier_id: 'sup-chain', firmware_version: '1.0.0', status: 'CLEARED', unit_count: 1, unit_cost_usd: 1, project_key: 'PROJA',
    });
    if (prevNode) {
      db.edges.set(`edge-chain-${i}`, {
        edge_key: `${id}->${prevNode}:INSTALLED_IN`, source_id: id, target_id: prevNode, relation: 'INSTALLED_IN', project_key: 'PROJA',
      });
    }
    prevNode = id;
  }
  db.artifacts.set('art-chain-105', {
    id: 'art-chain-105', kind: 'JIRA_ISSUE', external_key: 'PROJA-105', title: 'Deep chain gate',
    owner_account_id: null, owner_name: null, status: 'Open', url: '/browse/PROJA-105', project_key: 'PROJA',
  });
  db.edges.set('edge-chain-art', {
    edge_key: 'lot-chain-0->art-chain-105:TRACKED_IN_JIRA', source_id: 'lot-chain-0', target_id: 'art-chain-105', relation: 'TRACKED_IN_JIRA', project_key: 'PROJA',
  });
  const truncGate = await validateReleaseGateTransition({
    issue: { key: 'PROJA-105', fields: { summary: 'Deep dependency chain gate', project: { key: 'PROJA' } } },
  });
  const truncRovo = (await checkLotClearanceAction({
    input: { issueKey: 'PROJA-105', projectKey: 'PROJA' },
    context: { extension: { project: { key: 'PROJA' } } },
  })) as { success: boolean; data: { cleared: boolean; indeterminate?: boolean; truncated?: boolean } };
  const truncDash = (await uiResolverHandler(
    {
      call: { functionKey: 'getDashboardState', payload: {} },
      context: { extension: { project: { key: 'PROJA' }, issue: { key: 'PROJA-105' } } },
    },
    { principal: { accountId: 'lead-a' } },
  )) as { releaseGateEvaluation?: IssueReleaseGateEvaluation };
  assert.equal(truncGate.result, false);
  assert.equal(truncRovo.success, false);
  assert.equal(truncRovo.data.cleared, false);
  assert.equal(truncRovo.data.indeterminate, true);
  assert.equal(truncDash.releaseGateEvaluation?.status, 'INDETERMINATE');
  assert.equal(resolveIssueGatePresentation(truncDash.releaseGateEvaluation).badgeLabel, 'Indeterminate · Blocked');

  // Journey E2: Missing linked source record fails closed cleanly
  db.artifacts.set('art-broken-106', {
    id: 'art-broken-106', kind: 'JIRA_ISSUE', external_key: 'PROJA-106', title: 'Broken target',
    owner_account_id: null, owner_name: null, status: 'Open', url: '/browse/PROJA-106', project_key: 'PROJA',
  });
  db.edges.set('edge-broken-art', {
    edge_key: 'lot-missing-ghost->art-broken-106:TRACKED_IN_JIRA', source_id: 'lot-missing-ghost', target_id: 'art-broken-106', relation: 'TRACKED_IN_JIRA', project_key: 'PROJA',
  });
  const brokenGate = await validateReleaseGateTransition({
    issue: { key: 'PROJA-106', fields: { summary: 'Broken link', project: { key: 'PROJA' } } },
  });
  const brokenRovo = (await checkLotClearanceAction({
    input: { issueKey: 'PROJA-106', projectKey: 'PROJA' },
    context: { extension: { project: { key: 'PROJA' } } },
  })) as { success: boolean; data: { indeterminate?: boolean } };
  const brokenDash = (await uiResolverHandler(
    {
      call: { functionKey: 'getDashboardState', payload: {} },
      context: { extension: { project: { key: 'PROJA' }, issue: { key: 'PROJA-106' } } },
    },
    { principal: { accountId: 'lead-a' } },
  )) as { releaseGateEvaluation?: IssueReleaseGateEvaluation };
  assert.equal(brokenGate.result, false);
  assert.equal(brokenRovo.success, false);
  assert.equal(brokenRovo.data.indeterminate, true);
  assert.equal(brokenDash.releaseGateEvaluation?.status, 'INDETERMINATE');

  // Verify audit trail matches committed governance mutations accurately
  assert.ok(db.audits.some((a) => a.action_type === 'SBOM_CYCLONEDX_INGESTED'));
  assert.ok(db.audits.some((a) => a.action_type === 'VULNERABILITY_POLICY_UPDATED'));
  assert.ok(db.audits.some((a) => a.action_type === 'FINDING_TRIAGE_UPDATED'));
  assert.ok(db.audits.some((a) => a.action_type === 'STATUS_QUARANTINED'));
  assert.ok(db.audits.some((a) => a.action_type === 'WORKFLOW_GATE_PASSED'));
  assert.ok(db.audits.some((a) => a.action_type === 'WORKFLOW_GATE_BLOCKED'));
});

test('Wave 6 E2E Journeys F & G: Partial SBOM recovery, triage/hold preservation, tenant isolation, and >100 advisory retrieval fidelity', async (t) => {
  resetSchemaReadinessCacheForTest();
  const { db } = setupWave6Env(
    {
      PROJA: { BROWSE_PROJECTS: true, EDIT_ISSUES: true },
      PROJB: { BROWSE_PROJECTS: true, EDIT_ISSUES: true },
    },
    {},
  );
  t.after(() => mock.restoreAll());

  // Journey F1: Invalid / SPDX BOM fails before any persistence
  await assert.rejects(
    () =>
      uiResolverHandler(
        {
          call: { functionKey: 'ingestCycloneDxAction', payload: { rawBody: '{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT"}' } },
          context: { extension: { project: { key: 'PROJA' } } },
        },
        { principal: { accountId: 'lead-a' } },
      ),
    /SPDX/i,
  );
  assert.equal(db.sbomDocs.size, 0);
  assert.equal(db.audits.length, 0);

  // Journey F2: Partial observation failure marks SBOM PARTIAL without emitting SBOM_CYCLONEDX_INGESTED; retry preserves manual triage & quarantine
  const retryBom = JSON.stringify({
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber: 'urn:uuid:w6-retry-1',
    version: 1,
    components: [
      {
        'bom-ref': 'r-pkg',
        type: 'library',
        name: 'token-signer',
        version: '4.1.0',
        purl: 'pkg:npm/token-signer@4.1.0',
        hashes: [{ alg: 'SHA-256', content: SHA_A }],
      },
    ],
    vulnerabilities: [
      {
        id: 'CVE-2026-5001',
        source: { name: 'GHSA' },
        ratings: [{ method: 'CVSSv31', score: 8.6, severity: 'high' }],
        affects: [{ ref: 'r-pkg', versions: [{ version: '4.1.0', status: 'affected' }] }],
      },
    ],
  });

  db.failNextObservationInsert = true;
  await assert.rejects(
    () => ingestCycloneDxSbom({ projectKey: 'PROJA', actorId: 'lead-a', rawBody: retryBom }),
    (err: unknown) => err instanceof PartialSbomIngestionError && err.lifecycleState === 'PARTIAL',
  );
  assert.equal(db.audits.filter((a) => a.action_type === 'SBOM_CYCLONEDX_INGESTED').length, 0);
  const partialFinding = Array.from(db.packageFindings.values())[0];
  const partialLot = Array.from(db.lots.values())[0];
  assert.ok(partialFinding && partialLot);

  // Operator triages finding and quarantines lot while BOM is PARTIAL
  await uiResolverHandler(
    {
      call: {
        functionKey: 'triageFindingAction',
        payload: {
          findingId: String(partialFinding.id),
          applicabilityStatus: 'NOT_AFFECTED',
          analysisDetail: 'Mitigated before SBOM retry',
        },
      },
      context: { extension: { project: { key: 'PROJA' } } },
    },
    { principal: { accountId: 'lead-a' } },
  );
  await setLotQuarantineAction(
    {
      input: { lotId: String(partialLot.id), status: 'QUARANTINED', reason: 'Operator hold before retry' },
      context: { extension: { project: { key: 'PROJA' } } },
    },
    { principal: { accountId: 'lead-a' } },
  );

  // Retry succeeds cleanly with RETRY_COMPLETED while preserving manual triage and manual quarantine
  const retryRes = await ingestCycloneDxSbom({ projectKey: 'PROJA', actorId: 'lead-a', rawBody: retryBom });
  assert.equal(retryRes.status, 'RETRY_COMPLETED');
  assert.equal(retryRes.lifecycleState, 'COMPLETED');
  assert.equal(db.packageFindings.get(String(partialFinding.id))?.applicability_status, 'NOT_AFFECTED');
  assert.equal(db.packageFindings.get(String(partialFinding.id))?.evidence_source, 'MANUAL_TRIAGE');
  assert.equal(db.lots.get(String(partialLot.id))?.status, 'QUARANTINED');
  assert.equal(db.audits.filter((a) => a.action_type === 'SBOM_CYCLONEDX_INGESTED').length, 1);

  // Journey G: Tenant isolation between PROJA and PROJB with identical SBOM payload
  const projBRes = await ingestCycloneDxSbom({ projectKey: 'PROJB', actorId: 'lead-b', rawBody: retryBom });
  assert.equal(projBRes.status, 'INGESTED');
  assert.notEqual(projBRes.sbomId, retryRes.sbomId);

  // PROJA user cannot inspect PROJB or triage PROJB's finding
  const projBFinding = Array.from(db.packageFindings.values()).find((f) => f.project_key === 'PROJB')!;
  await assert.rejects(
    () =>
      uiResolverHandler(
        {
          call: { functionKey: 'getDashboardState', payload: { projectKey: 'PROJB' } },
          context: { extension: { project: { key: 'PROJA' } } },
        },
        { principal: { accountId: 'lead-a' } },
      ),
    /mismatch|cross-project|conflict/i,
  );
  await assert.rejects(
    () =>
      uiResolverHandler(
        {
          call: {
            functionKey: 'triageFindingAction',
            payload: { findingId: String(projBFinding.id), applicabilityStatus: 'FIXED' },
          },
          context: { extension: { project: { key: 'PROJA' } } },
        },
        { principal: { accountId: 'lead-a' } },
      ),
    /not found in project PROJA/i,
  );

  // Verify blocker fix: >100 advisories within 200 findings are all retrieved by getDashboardState and visible to UI filtering
  for (let i = 1; i <= 125; i += 1) {
    const advId = `adv-scale-${i}`;
    db.advisories.set(advId, {
      id: advId,
      project_key: 'PROJA',
      advisory_key_sha256: i.toString(16).padStart(64, '0'),
      source_name: 'NVD',
      primary_id: `CVE-2026-${String(1000 + i)}`,
      source_url: null,
      aliases_json: '[]',
      primary_severity: i === 125 ? 'CRITICAL' : 'LOW',
      cvss_version: '3.1',
      cvss_score: i === 125 ? 9.9 : 2.0,
      cvss_vector: null,
      ratings_json: '[]',
      cwes_json: '[]',
      summary: `Scale advisory ${i}`,
      description: null,
      references_json: '[]',
      recommendation_text: null,
      published_at: null,
      updated_at: null,
      ingested_updated_at: `2026-12-01T00:00:${String(i % 60).padStart(2, '0')}Z`,
    });
    db.packageFindings.set(`fnd-scale-${i}`, {
      id: `fnd-scale-${i}`,
      project_key: 'PROJA',
      lot_id: String(partialLot.id),
      advisory_id: advId,
      applicability_status: 'AFFECTED',
      match_confidence: 'RANGE_EVALUATED',
      evidence_source: 'CYCLONEDX_VULNERABILITIES',
      analysis_state: null,
      analysis_justification: null,
      analysis_detail: null,
      affected_range_raw: '>=1.0.0',
      fixed_version: null,
      fix_provenance: 'NONE',
      recommended_upgrade: null,
      source_sbom_id: retryRes.sbomId,
      created_by: 'sbom',
      updated_by: 'sbom',
      created_at: '2026-12-01T00:00:00Z',
      updated_at: '2026-12-01T00:00:00Z',
    });
  }
  const scaleDash = (await uiResolverHandler(
    {
      call: { functionKey: 'getDashboardState', payload: {} },
      context: { extension: { project: { key: 'PROJA' } } },
    },
    { principal: { accountId: 'lead-a' } },
  )) as { advisories: AdvisoryRecord[]; packageFindings: PackageFindingRecord[] };
  assert.equal(scaleDash.advisories.length, 126);
  const advMap = new Map(scaleDash.advisories.map((a) => [a.id, a]));
  const filteredCritical = filterAndPaginateFindings({
    findings: scaleDash.packageFindings,
    advisoriesById: advMap,
    lotNamesById: new Map([[String(partialLot.id), String(partialLot.lot_code)]]),
    severityFilter: 'CRITICAL',
    applicabilityFilter: 'ALL',
    page: 1,
  });
  assert.equal(filteredCritical.filteredCount, 1);
  assert.equal(filteredCritical.visibleFindings[0].advisoryId, 'adv-scale-125');
});
