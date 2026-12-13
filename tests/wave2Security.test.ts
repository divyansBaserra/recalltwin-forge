import test, { mock } from 'node:test';
import assert from 'node:assert/strict';
import api from '@forge/api';
import { kvs } from '@forge/kvs';
import { sql, UpdateQueryResponse } from '@forge/sql';
import { graph } from '@forge/teamwork-graph';
import { ValidationError } from '../src/domain/validation';
import { getOrCreateSbomSecret, ingestSbomWebhook, normalizeSbomWebhookPayload } from '../src/handlers/webhookIngest';
import {
  checkLotClearanceAction,
  publishCapaDossierAction,
  recommendUnloadedSmeAction,
  setLotQuarantineAction,
  simulateQuarantineAction,
  traceLotBlastRadiusAction,
} from '../src/handlers/rovoActions';
import { uiResolverHandler } from '../src/handlers/uiResolver';
import { checkUserJiraPermission } from '../src/services/atlassianSync';
import { seedRecallScenario } from '../src/services/demoSeeder';
import {
  authorizeRovoMutationContext,
  requireJiraProjectPermission,
  resolveVerifiedUiProjectKey,
  verifyJiraIssueTarget,
} from '../src/services/jiraAuth';
import {
  createCustomLotAndLineage,
  linkJiraIssueToLot,
  spawnEightDActionPlan,
} from '../src/services/lotService';
import {
  clearWorkspaceRecords,
  recordAuditEvent,
  upsertLot,
  upsertSupplier,
} from '../src/storage/repository';
import {
  fetchTeamworkContext,
  handleConnectionChange,
  readProjectTwgStatus,
  syncLotsToTeamworkGraph,
} from '../src/services/twgService';

interface SupRow {
  id: string;
  name: string;
  tier: 'TIER_1' | 'TIER_2';
  region: string;
  risk_rating: number;
  backup_supplier_id: string | null;
  max_weekly_capacity_units: number | null;
  project_key: string;
}

interface LotRow {
  id: string;
  lot_code: string;
  part_number: string;
  part_name: string;
  supplier_id: string;
  firmware_version: string | null;
  status: 'CLEARED' | 'AT_RISK' | 'QUARANTINED';
  unit_count: number;
  unit_cost_usd: number;
  project_key: string;
}

interface AsmRow {
  id: string;
  name: string;
  product_line: string;
  regulated_standard: 'PCI_DSS_4_0' | 'SOC2_TYPE_II' | 'ISO_27001' | 'FDA_21_CFR_820' | 'ISO_26262' | 'AS9100';
  sla_penalty_per_day_usd: number;
  project_key: string;
}

interface EdgeRow {
  edge_key: string;
  source_id: string;
  target_id: string;
  relation: 'SUPPLIES' | 'INSTALLED_IN' | 'GOVERNED_BY_SOP' | 'TRACKED_IN_JIRA' | 'BLOCKS_GOAL';
  project_key: string;
}

interface ArtRow {
  id: string;
  kind: 'JIRA_ISSUE' | 'CONFLUENCE_SOP' | 'ATLASSIAN_GOAL';
  external_key: string;
  title: string;
  owner_account_id: string | null;
  owner_name: string | null;
  status: string | null;
  url: string | null;
  project_key: string;
}

interface AuditRow {
  id: string;
  lot_id: string;
  actor_account_id: string;
  action_type: string;
  detail: string;
  created_at: string;
  project_key: string;
}

class Wave2MemorySql {
  suppliers = new Map<string, SupRow>();
  lots = new Map<string, LotRow>();
  assemblies = new Map<string, AsmRow>();
  edges = new Map<string, EdgeRow>();
  artifacts = new Map<string, ArtRow>();
  identities = new Map<string, Record<string, unknown>>();
  audits: AuditRow[] = [];
  writeLog: string[] = [];
  onQueryHook?: (query: string, params: unknown[]) => void;

  prepare(statement: string) {
    const query = statement.replace(/\s+/g, ' ').trim();
    let bound: unknown[] = [];
    const handle = {
      bindParams: (...params: unknown[]) => {
        bound = params;
        return handle;
      },
      execute: async () => this.run(query, bound),
    };
    return handle;
  }

  private dupErr(id: string): Error & { context: { debug: { code: string; errno: number; message: string } } } {
    const msg = `Duplicate entry '${id}' for key 'PRIMARY'`;
    const err = new Error(msg) as Error & { context: { debug: { code: string; errno: number; message: string } } };
    err.context = { debug: { code: 'ER_DUP_ENTRY', errno: 1062, message: msg } };
    return err;
  }

  private okUpdate(affectedRows: number): { rows: UpdateQueryResponse } {
    return {
      rows: {
        affectedRows,
        fieldCount: 0,
        info: `Rows matched: ${affectedRows}  Changed: ${affectedRows}  Warnings: 0`,
        insertId: 0,
        serverStatus: 2,
        warningStatus: 0,
      },
    };
  }

  migratedNames: string[] = [];

  private run(query: string, params: unknown[]): { rows: unknown } {
    if (query.includes('__migrations')) {
      if (query.startsWith('SELECT ')) {
        return { rows: this.migratedNames.map((name) => ({ name })) };
      }
      if (query.startsWith('INSERT ')) {
        const name = typeof params[0] === 'string' ? params[0] : `mig-${this.migratedNames.length}`;
        this.migratedNames.push(name);
      }
      return { rows: [] };
    }
    if (
      query.startsWith('SELECT ') &&
      query.includes('FROM rt_sbom_documents WHERE serial_number IS NOT NULL')
    ) {
      return { rows: [] };
    }
    this.onQueryHook?.(query, params);
    if (/^(INSERT|UPDATE|DELETE)\b/i.test(query)) {
      this.writeLog.push(query);
    }

    if (query.startsWith('SELECT id, name, tier, region, risk_rating')) {
      const scope = String(params[0]);
      return { rows: Array.from(this.suppliers.values()).filter((r) => r.project_key === scope) };
    }
    if (query.startsWith('SELECT id, lot_code, part_number, part_name, supplier_id')) {
      if (query.includes('WHERE id = ? AND project_key = ?')) {
        const [id, scope] = params.map(String);
        const row = this.lots.get(id);
        return { rows: row && row.project_key === scope ? [row] : [] };
      }
      const scope = String(params[0]);
      return { rows: Array.from(this.lots.values()).filter((r) => r.project_key === scope) };
    }
    if (query.startsWith('SELECT id, name, product_line, regulated_standard')) {
      const scope = String(params[0]);
      return { rows: Array.from(this.assemblies.values()).filter((r) => r.project_key === scope) };
    }
    if (query.startsWith('SELECT source_id, target_id, relation FROM rt_lot_edges')) {
      const scope = String(params[0]);
      return { rows: Array.from(this.edges.values()).filter((r) => r.project_key === scope) };
    }
    if (query.startsWith('SELECT id, kind, external_key, title')) {
      const scope = String(params[0]);
      return { rows: Array.from(this.artifacts.values()).filter((r) => r.project_key === scope) };
    }
    if (query.startsWith('SELECT id FROM rt_component_lots WHERE project_key = ?')) {
      const scope = String(params[0]);
      const q1 = String(params[1]).toLowerCase();
      const q2 = String(params[2]).toLowerCase();
      const found = Array.from(this.lots.values()).find(
        (r) => r.project_key === scope && (r.id.toLowerCase() === q1 || r.lot_code.toLowerCase() === q2),
      );
      return { rows: found ? [{ id: found.id }] : [] };
    }
    if (query.startsWith('SELECT id FROM rt_linked_artifacts WHERE project_key = ?')) {
      const scope = String(params[0]);
      const q1 = String(params[1]).toLowerCase();
      const q2 = String(params[2]).toLowerCase();
      const found = Array.from(this.artifacts.values()).find(
        (r) => r.project_key === scope && (r.id.toLowerCase() === q1 || r.external_key.toLowerCase() === q2),
      );
      return { rows: found ? [{ id: found.id }] : [] };
    }
    if (query.startsWith('SELECT COUNT(*) AS match_count, MIN(id) AS single_id FROM rt_linked_artifacts')) {
      const keyLower = String(params[0]).toLowerCase();
      const preferred = String(params[1]).trim().toUpperCase();
      const matches = Array.from(this.artifacts.values())
        .filter(
          (r) =>
            r.kind === 'JIRA_ISSUE' &&
            r.external_key.toLowerCase() === keyLower &&
            r.project_key.trim().toUpperCase() === preferred,
        )
        .sort((a, b) => a.id.localeCompare(b.id));
      return {
        rows: [
          {
            match_count: matches.length,
            single_id: matches[0]?.id ?? null,
          },
        ],
      };
    }
    if (query.startsWith('SELECT UPPER(TRIM(project_key)) AS project_key, COUNT(*) AS match_count, MIN(id) AS single_id FROM rt_linked_artifacts')) {
      const keyLower = String(params[0]).toLowerCase();
      const byProject = new Map<string, ArtRow[]>();
      for (const r of this.artifacts.values()) {
        if (r.kind === 'JIRA_ISSUE' && r.external_key.toLowerCase() === keyLower) {
          const proj = r.project_key.trim().toUpperCase();
          const list = byProject.get(proj) ?? [];
          list.push(r);
          byProject.set(proj, list);
        }
      }
      const rows = Array.from(byProject.entries())
        .sort(([a], [b]) => a.localeCompare(b))
        .slice(0, 50)
        .map(([project_key, list]) => {
          const sorted = [...list].sort((a, b) => a.id.localeCompare(b.id));
          return {
            project_key,
            match_count: sorted.length,
            single_id: sorted[0]?.id ?? null,
          };
        });
      return { rows };
    }
    if (query.startsWith('SELECT id, lot_id, actor_account_id, action_type')) {
      const scope = String(params[0]);
      return { rows: this.audits.filter((a) => a.project_key === scope) };
    }
    if (query.startsWith('SELECT COUNT(*) AS cnt FROM rt_audit_events')) {
      const scope = String(params[0]);
      return { rows: [{ cnt: this.audits.filter((a) => a.project_key === scope).length }] };
    }
    if (query.startsWith('SELECT project_key, lot_code, part_number FROM rt_component_lots WHERE id = ?')) {
      const row = this.lots.get(String(params[0]));
      return { rows: row ? [{ project_key: row.project_key, lot_code: row.lot_code, part_number: row.part_number }] : [] };
    }
    if (query.startsWith('SELECT project_key FROM ')) {
      const pk = String(params[0]);
      if (query.includes('FROM rt_suppliers')) return { rows: this.suppliers.has(pk) ? [{ project_key: this.suppliers.get(pk)!.project_key }] : [] };
      if (query.includes('FROM rt_component_lots')) return { rows: this.lots.has(pk) ? [{ project_key: this.lots.get(pk)!.project_key }] : [] };
      if (query.includes('FROM rt_assemblies')) return { rows: this.assemblies.has(pk) ? [{ project_key: this.assemblies.get(pk)!.project_key }] : [] };
      if (query.includes('FROM rt_linked_artifacts')) return { rows: this.artifacts.has(pk) ? [{ project_key: this.artifacts.get(pk)!.project_key }] : [] };
      if (query.includes('FROM rt_lot_edges')) return { rows: this.edges.has(pk) ? [{ project_key: this.edges.get(pk)!.project_key }] : [] };
    }
    if (query.startsWith('UPDATE rt_component_lots SET status = ? WHERE id = ? AND project_key = ?')) {
      const [status, id, scope] = params;
      const row = this.lots.get(String(id));
      if (row && row.project_key === String(scope)) {
        row.status = status as LotRow['status'];
        return this.okUpdate(1);
      }
      return this.okUpdate(0);
    }
    if (query.startsWith('UPDATE rt_component_lots SET lot_code = ?')) {
      const [lot_code, part_number, part_name, supplier_id, firmware_version, status, unit_count, unit_cost_usd, id, scope] = params;
      const row = this.lots.get(String(id));
      if (row && row.project_key === String(scope)) {
        row.lot_code = String(lot_code);
        row.part_number = String(part_number);
        row.part_name = String(part_name);
        row.supplier_id = String(supplier_id);
        row.firmware_version = firmware_version ? String(firmware_version) : null;
        row.status = status as LotRow['status'];
        row.unit_count = Number(unit_count);
        row.unit_cost_usd = Number(unit_cost_usd);
        return this.okUpdate(1);
      }
      return this.okUpdate(0);
    }
    if (query.startsWith('UPDATE rt_lot_edges SET ')) {
      const [, , , edgeKey, scope] = params;
      const row = this.edges.get(String(edgeKey));
      if (row && row.project_key === String(scope)) {
        return this.okUpdate(1);
      }
      return this.okUpdate(0);
    }
    if (query.startsWith('INSERT INTO rt_audit_events')) {
      const [id, lot_id, actor_account_id, action_type, detail, created_at, project_key] = params.map(String);
      this.audits.unshift({ id, lot_id, actor_account_id, action_type, detail, created_at, project_key });
      return { rows: [] };
    }
    if (query.startsWith('INSERT INTO rt_suppliers')) {
      const [id, name, tier, region, risk_rating, backup_supplier_id, max_weekly_capacity_units, project_key] = params;
      const key = String(id);
      if (this.suppliers.has(key)) throw this.dupErr(key);
      this.suppliers.set(key, {
        id: key,
        name: String(name),
        tier: tier as SupRow['tier'],
        region: String(region),
        risk_rating: Number(risk_rating),
        backup_supplier_id: backup_supplier_id ? String(backup_supplier_id) : null,
        max_weekly_capacity_units: max_weekly_capacity_units !== null ? Number(max_weekly_capacity_units) : null,
        project_key: String(project_key),
      });
      return { rows: [] };
    }
    if (query.startsWith('INSERT INTO rt_component_lots')) {
      const [id, lot_code, part_number, part_name, supplier_id, firmware_version, status, unit_count, unit_cost_usd, project_key] = params;
      const key = String(id);
      if (this.lots.has(key)) throw this.dupErr(key);
      this.lots.set(key, {
        id: key,
        lot_code: String(lot_code),
        part_number: String(part_number),
        part_name: String(part_name),
        supplier_id: String(supplier_id),
        firmware_version: firmware_version ? String(firmware_version) : null,
        status: status as LotRow['status'],
        unit_count: Number(unit_count),
        unit_cost_usd: Number(unit_cost_usd),
        project_key: String(project_key),
      });
      return { rows: [] };
    }
    if (query.startsWith('INSERT INTO rt_assemblies')) {
      const [id, name, product_line, regulated_standard, sla_penalty_per_day_usd, project_key] = params;
      const key = String(id);
      if (this.assemblies.has(key)) throw this.dupErr(key);
      this.assemblies.set(key, {
        id: key,
        name: String(name),
        product_line: String(product_line),
        regulated_standard: regulated_standard as AsmRow['regulated_standard'],
        sla_penalty_per_day_usd: Number(sla_penalty_per_day_usd),
        project_key: String(project_key),
      });
      return { rows: [] };
    }
    if (query.startsWith('INSERT INTO rt_linked_artifacts')) {
      const [id, kind, external_key, title, owner_account_id, owner_name, status, url, project_key] = params;
      const key = String(id);
      if (this.artifacts.has(key)) throw this.dupErr(key);
      this.artifacts.set(key, {
        id: key,
        kind: kind as ArtRow['kind'],
        external_key: String(external_key),
        title: String(title),
        owner_account_id: owner_account_id ? String(owner_account_id) : null,
        owner_name: owner_name ? String(owner_name) : null,
        status: status ? String(status) : null,
        url: url ? String(url) : null,
        project_key: String(project_key),
      });
      return { rows: [] };
    }
    if (query.startsWith('UPDATE rt_linked_artifacts SET')) {
      const [kind, external_key, title, owner_account_id, owner_name, status, url, id, scope] = params;
      const row = this.artifacts.get(String(id));
      if (row && row.project_key === String(scope)) {
        row.kind = kind as ArtRow['kind'];
        row.external_key = String(external_key);
        row.title = String(title);
        row.owner_account_id = owner_account_id ? String(owner_account_id) : null;
        row.owner_name = owner_name ? String(owner_name) : null;
        row.status = status ? String(status) : null;
        row.url = url ? String(url) : null;
        return this.okUpdate(1);
      }
      return this.okUpdate(0);
    }
    if (query.startsWith('INSERT INTO rt_lot_edges')) {
      const [edge_key, source_id, target_id, relation, project_key] = params.map(String);
      if (this.edges.has(edge_key)) throw this.dupErr(edge_key);
      this.edges.set(edge_key, {
        edge_key,
        source_id,
        target_id,
        relation: relation as EdgeRow['relation'],
        project_key,
      });
      return { rows: [] };
    }
    if (query.startsWith('DELETE FROM ')) {
      const scope = String(params[0]);
      if (query.includes('rt_audit_events')) this.audits = this.audits.filter((a) => a.project_key !== scope);
      if (query.includes('rt_linked_artifacts')) for (const [k, v] of this.artifacts) if (v.project_key === scope) this.artifacts.delete(k);
      if (query.includes('rt_lot_edges')) for (const [k, v] of this.edges) if (v.project_key === scope) this.edges.delete(k);
      if (query.includes('rt_assemblies')) for (const [k, v] of this.assemblies) if (v.project_key === scope) this.assemblies.delete(k);
      if (query.includes('rt_component_lots')) for (const [k, v] of this.lots) if (v.project_key === scope) this.lots.delete(k);
      if (query.includes('rt_suppliers')) for (const [k, v] of this.suppliers) if (v.project_key === scope) this.suppliers.delete(k);
      if (query.includes('rt_package_identities')) for (const [k, v] of this.identities) if (v.project_key === scope) this.identities.delete(k);
      return { rows: [] };
    }
    if (query.includes('FROM rt_package_identities')) {
      if (query.includes('WHERE project_key = ? AND artifact_key_sha256 = ?')) {
        const [scope, hash] = params.map(String);
        const found = Array.from(this.identities.values()).find(
          (r) => r.project_key === scope && r.artifact_key_sha256 === hash,
        );
        return { rows: found ? [found] : [] };
      }
      if (query.includes('WHERE lot_id = ?')) {
        const row = this.identities.get(String(params[0]));
        return { rows: row ? [row] : [] };
      }
      const scope = String(params[0]);
      return { rows: Array.from(this.identities.values()).filter((r) => r.project_key === scope) };
    }
    if (query.startsWith('INSERT INTO rt_package_identities')) {
      const [
        lot_id, project_key, identity_kind, artifact_key_sha256, canonical_artifact_identity,
        canonical_purl, raw_purl, ecosystem, namespace, package_name, version_string,
        registry_origin, registry_trust, digest_alg, digest_hex, qualifiers_json, registry_alias,
      ] = params;
      const key = String(lot_id);
      if (this.identities.has(key)) throw this.dupErr(key);
      this.identities.set(key, {
        lot_id: key, project_key, identity_kind, artifact_key_sha256, canonical_artifact_identity,
        canonical_purl, raw_purl, ecosystem, namespace, package_name, version_string,
        registry_origin, registry_trust, digest_alg, digest_hex, qualifiers_json, registry_alias,
      });
      return { rows: [] };
    }
    if (query.startsWith('UPDATE rt_package_identities SET')) {
      const lotId = String(params[7]);
      const scope = String(params[8]);
      const existing = this.identities.get(lotId);
      return existing && existing.project_key === scope ? this.okUpdate(1) : this.okUpdate(0);
    }
    if (
      query.includes('FROM rt_sbom_documents') ||
      query.includes('FROM rt_sbom_components') ||
      query.includes('FROM rt_edge_evidence') ||
      query.includes('FROM rt_advisories') ||
      query.includes('FROM rt_package_findings') ||
      query.includes('FROM rt_finding_observations')
    ) {
      return { rows: [] };
    }
    throw new Error(`Unexpected SQL in Wave 2 test: ${query}`);
  }
}

interface MockOptions {
  permsByProject?: Record<string, Record<string, boolean>>;
  issues?: Record<string, { projectKey?: unknown; summary?: string; status?: string }>;
  createmetaProjects?: string[];
  assignableUsersByProject?: Record<string, Array<{ accountId: string; displayName: string }>>;
  kvsValues?: Record<string, unknown>;
  failCreateIssueAfterCount?: number;
  failComment?: boolean;
  failConfluence?: boolean;
  setObjectsHandler?: (req: {
    connectionId: string;
    objects: Array<Record<string, unknown>>;
  }) => Promise<{
    success: boolean;
    results?: { accepted?: Array<{ key?: string }>; rejected?: Array<{ key?: string }> };
  }>;
}

function setupWave2Mocks(opts: MockOptions = {}) {
  const db = new Wave2MemorySql();
  const kvsStore = new Map<string, unknown>(Object.entries(opts.kvsValues ?? {}));
  const secrets = new Map<string, string>();
  const jiraWrites: string[] = [];
  const jiraReadLog: string[] = [];
  const kvsGetLog: string[] = [];
  const kvsSetLog: Array<{ key: string; value: unknown }> = [];
  const twgCallLog: Array<{ query: string; variables: Record<string, unknown> }> = [];
  const setObjectsLog: Array<{ connectionId: string; objects: Array<Record<string, unknown>> }> = [];
  let issueCreateSeq = 0;

  mock.method(sql, 'prepare', (stmt: string) => db.prepare(stmt));
  mock.method(sql, 'executeDDL', async (stmt: string) => {
    if (stmt.includes('SELECT id, name, migratedAt FROM __migrations')) {
      return { rows: db.migratedNames.map((name, idx) => ({ id: idx + 1, name, migratedAt: new Date() })) };
    }
    return { rows: [] };
  });
  mock.method(sql, 'executeRaw', async () => ({ rows: [] }));
  mock.method(kvs, 'get', async (k: string) => {
    kvsGetLog.push(k);
    return kvsStore.get(k) ?? null;
  });
  mock.method(kvs, 'set', async (k: string, v: unknown) => {
    kvsSetLog.push({ key: k, value: v });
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
              if (!cur || cur[f.property] !== f.values[0]) {
                throw new Error('CONDITION_FAILED');
              }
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
              if (!cur || cur[f.property] !== f.values[0]) {
                throw new Error('CONDITION_FAILED');
              }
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
  mock.method(kvs, 'getSecret', async (k: string) => secrets.get(k) ?? null);
  mock.method(kvs, 'setSecret', async (k: string, v: string) => {
    secrets.set(k, v);
  });
  mock.method(graph, 'setObjects', async (req: { connectionId: string; objects: Array<Record<string, unknown>> }) => {
    setObjectsLog.push(req);
    if (opts.setObjectsHandler) {
      return opts.setObjectsHandler(req);
    }
    return {
      success: true,
      results: {
        accepted: req.objects.map((o) => ({ key: String(o.id ?? '') })),
        rejected: [],
      },
    };
  });

  mock.method(api, 'asUser', () => ({
    requestJira: async (routeObj: { value?: string } | string, init?: { method?: string; body?: string }) => {
      const path = typeof routeObj === 'string' ? routeObj : String(routeObj?.value ?? '');
      if (path.includes('/rest/api/3/mypermissions')) {
        const qIndex = path.indexOf('?');
        const sp = new URLSearchParams(qIndex >= 0 ? path.slice(qIndex + 1) : '');
        const requestedPerms = (sp.get('permissions') ?? '').split(',').filter(Boolean);
        const qProj = sp.get('projectKey');
        const qIssue = sp.get('issueKey');
        const rawIssueProj = qIssue ? opts.issues?.[qIssue]?.projectKey : undefined;
        const effectiveProj =
          qProj ?? (typeof rawIssueProj === 'string' ? rawIssueProj.trim().toUpperCase() : undefined) ?? '';
        const projPerms = opts.permsByProject?.[effectiveProj] ?? {};
        const permissions: Record<string, { havePermission: boolean }> = {};
        for (const p of requestedPerms) {
          permissions[p] = { havePermission: Boolean(projPerms[p]) };
        }
        return { ok: true, status: 200, json: async () => ({ permissions }) };
      }
      if (path.startsWith('/rest/api/3/issue/createmeta/')) {
        const proj = path.split('/')[6] ?? '';
        const allowed = opts.createmetaProjects ? opts.createmetaProjects.includes(proj) : Boolean(opts.permsByProject?.[proj]?.CREATE_ISSUES);
        if (!allowed) {
          return { ok: false, status: 404, json: async () => ({}) };
        }
        return { ok: true, status: 200, json: async () => ({ issueTypes: [{ name: 'Task', subtask: false }] }) };
      }
      if (path.startsWith('/rest/api/3/issue/') && (!init?.method || init.method === 'GET')) {
        const issueKey = path.slice('/rest/api/3/issue/'.length).split('?')[0];
        const found = opts.issues?.[issueKey];
        if (!found) {
          return { ok: false, status: 404, json: async () => ({}) };
        }
        return {
          ok: true,
          status: 200,
          json: async () => ({
            key: issueKey,
            fields: {
              summary: found.summary ?? `Summary for ${issueKey}`,
              status: { name: found.status ?? 'IN_PROGRESS' },
              project: { key: found.projectKey },
            },
          }),
        };
      }
      if (path === '/rest/api/3/issue' && init?.method === 'POST') {
        issueCreateSeq += 1;
        if (opts.failCreateIssueAfterCount !== undefined && issueCreateSeq > opts.failCreateIssueAfterCount) {
          return { ok: false, status: 500, json: async () => ({}) };
        }
        const parsed = JSON.parse(init.body ?? '{}') as { fields?: { project?: { key?: string } } };
        const proj = parsed.fields?.project?.key ?? 'PROJ';
        const key = `${proj}-${100 + issueCreateSeq}`;
        jiraWrites.push(`POST /issue ${key}`);
        return { ok: true, status: 201, json: async () => ({ id: String(issueCreateSeq), key }) };
      }
      if (path.endsWith('/assignee') && init?.method === 'PUT') {
        jiraWrites.push(`PUT ${path}`);
        return { ok: true, status: 204, json: async () => ({}) };
      }
      if (path.endsWith('/comment') && init?.method === 'POST') {
        jiraWrites.push(`POST ${path}`);
        return opts.failComment ? { ok: false, status: 500, json: async () => ({}) } : { ok: true, status: 201, json: async () => ({}) };
      }
      if (path.includes('/rest/api/3/user/assignable/search')) {
        jiraReadLog.push(path);
        const qIndex = path.indexOf('?');
        const sp = new URLSearchParams(qIndex >= 0 ? path.slice(qIndex + 1) : '');
        const proj = sp.get('project') ?? '';
        return { ok: true, status: 200, json: async () => opts.assignableUsersByProject?.[proj] ?? [] };
      }
      if (path.includes('/rest/api/3/users/search')) {
        jiraReadLog.push(path);
        return { ok: true, status: 200, json: async () => [] };
      }
      if (path.includes('/rest/api/3/search/jql')) {
        jiraReadLog.push(path);
        return { ok: true, status: 200, json: async () => ({ issues: [] }) };
      }
      return { ok: true, status: 200, json: async () => ({}) };
    },
    requestTeamworkGraph: async (query: string, variables: Record<string, unknown>) => {
      twgCallLog.push({ query, variables });
      return { ok: false, status: 404, json: async () => ({}) };
    },
    requestConfluence: async (routeObj: { value?: string } | string, init?: { method?: string }) => {
      const path = typeof routeObj === 'string' ? routeObj : String(routeObj?.value ?? '');
      if (opts.failConfluence) {
        return { ok: false, status: 403, json: async () => ({}) };
      }
      if (path.includes('/wiki/api/v2/spaces')) {
        return { ok: true, status: 200, json: async () => ({ results: [{ id: 'sp-1', key: 'ENG', name: 'Engineering' }] }) };
      }
      if (path === '/wiki/api/v2/pages' && init?.method === 'POST') {
        jiraWrites.push('POST /wiki/api/v2/pages');
        return { ok: true, status: 200, json: async () => ({ id: 'pg-1', title: '8D Report', _links: { webui: '/spaces/ENG/pages/1' } }) };
      }
      return { ok: false, status: 404, json: async () => ({}) };
    },
  }));

  return { db, kvsStore, jiraWrites, jiraReadLog, kvsGetLog, kvsSetLog, twgCallLog, setObjectsLog };
}

test('Wave 2: Unauthorized Jira mutations fail before any SQL writes while read-only flows still work', async (t) => {
  const { db, jiraWrites } = setupWave2Mocks({
    permsByProject: {
      PROJA: { BROWSE_PROJECTS: true, EDIT_ISSUES: false, CREATE_ISSUES: false, ASSIGN_ISSUES: false },
    },
    issues: { 'PROJA-10': { projectKey: 'PROJA', summary: 'Gate' } },
  });
  t.after(() => mock.restoreAll());

  await upsertSupplier({ id: 'pa-sup', name: 'Sup A', tier: 'TIER_1', region: 'us', riskRating: 50 }, 'PROJA');
  await upsertLot(
    {
      id: 'pa-lot',
      lotCode: 'REL-PA-1',
      partNumber: '@pa/pkg',
      partName: 'PA Pkg',
      supplierId: 'pa-sup',
      status: 'QUARANTINED',
      unitCount: 100,
      unitCostUsd: 50,
    },
    'PROJA',
  );
  db.writeLog = [];

  const ctxProja = { context: { extension: { project: { key: 'PROJA' }, issue: { key: 'PROJA-10' } } } };
  const actor = { principal: { accountId: 'viewer-user' } };

  for (const [functionKey, payload] of [
    ['updateLotStatusAction', { lotId: 'pa-lot', status: 'CLEARED', reason: 'Bypass', issueKey: 'PROJA-10' }],
    ['publishDossierAction', { lotId: 'pa-lot' }],
    ['seedDemoWorkspace', { confirmReset: true, confirmProjectKey: 'PROJA' }],
    ['syncTwgConnector', {}],
    ['createLotAction', { lotCode: 'REL-NEW', partNumber: '@p/x', partName: 'X', status: 'AT_RISK', unitCount: 10, unitCostUsd: 5, supplierId: 'pa-sup' }],
    ['linkIssueToLotAction', { lotId: 'pa-lot', issueKey: 'PROJA-10' }],
    ['assignSmeToIssueAction', { lotId: 'pa-lot', issueKey: 'PROJA-10', assigneeAccountId: 'u-2' }],
    ['spawnEightDPlanAction', { lotId: 'pa-lot' }],
    ['cascadeHoldLotsAction', { lotIds: ['pa-lot'] }],
    ['getSbomWebhookAction', { reveal: true }],
  ] as Array<[string, Record<string, unknown>]>) {
    await assert.rejects(
      () => uiResolverHandler({ call: { functionKey, payload }, ...ctxProja }, actor),
      ValidationError,
      `${functionKey} should reject unauthorized viewer`,
    );
  }

  assert.equal(db.writeLog.length, 0, 'Unauthorized Jira mutations must cause zero SQL writes');
  assert.equal(jiraWrites.length, 0, 'Unauthorized Jira mutations must cause zero Jira/Confluence writes');
  assert.equal(db.lots.get('pa-lot')?.status, 'QUARANTINED');

  // Client-supplied cross-project override and missing context are also rejected before SQL writes
  await assert.rejects(
    () =>
      uiResolverHandler(
        {
          call: {
            functionKey: 'createLotAction',
            payload: { projectKey: 'PROJB', lotCode: 'REL-EVIL', partNumber: '@e/x', partName: 'E', status: 'CLEARED', unitCount: 1, unitCostUsd: 1, supplierId: 'pa-sup' },
          },
          ...ctxProja,
        },
        actor,
      ),
    /Cross-project request rejected/i,
  );
  await assert.rejects(
    () =>
      uiResolverHandler(
        { call: { functionKey: 'updateLotStatusAction', payload: { lotId: 'pa-lot', status: 'CLEARED' } }, context: {} },
        actor,
      ),
    /project context is required/i,
  );
  assert.equal(db.writeLog.length, 0);

  // Read-only simulation remains accessible to viewer without EDIT_ISSUES
  const simRes = (await uiResolverHandler(
    { call: { functionKey: 'runSimulation', payload: { targetLotId: 'pa-lot', scenario: 'QUARANTINE_NOW' } }, ...ctxProja },
    actor,
  )) as { targetLotId: string };
  assert.equal(simRes.targetLotId, 'pa-lot');
});

test('Wave 2: Jira authorization helper rejects unauthorized / unscoped calls before writes', async (t) => {
  setupWave2Mocks({
    permsByProject: {
      PROJA: { EDIT_ISSUES: false, CREATE_ISSUES: false },
      PROJB: { EDIT_ISSUES: true },
    },
    issues: {
      'PROJA-5': { projectKey: 'PROJA' },
      'PROJB-5': { projectKey: 'PROJB' },
    },
  });
  t.after(() => mock.restoreAll());

  assert.equal(await checkUserJiraPermission('EDIT_ISSUES', undefined, undefined), false);
  await assert.rejects(() => requireJiraProjectPermission('PROJA', ['EDIT_ISSUES'], 'testRovo', 'PROJA-5'), ValidationError);
  await assert.rejects(() => verifyJiraIssueTarget('PROJB-5', 'PROJA'), /belongs to project PROJB/i);
  assert.throws(() => resolveVerifiedUiProjectKey('PROJA', 'PROJB', 'testAction'), ValidationError);
});

test('Wave 2: Invalid or cross-project Jira targets cause zero SQL writes and external failures warn cleanly', async (t) => {
  const { db, jiraWrites } = setupWave2Mocks({
    permsByProject: {
      PROJA: { BROWSE_PROJECTS: true, EDIT_ISSUES: true, CREATE_ISSUES: true, ASSIGN_ISSUES: true },
      PROJB: { EDIT_ISSUES: true, CREATE_ISSUES: true },
    },
    issues: {
      'PROJA-10': { projectKey: 'PROJA', summary: 'Valid PA issue' },
      'PROJB-99': { projectKey: 'PROJB', summary: 'Foreign PB issue' },
    },
    createmetaProjects: ['PROJA'],
    failCreateIssueAfterCount: 0,
    failComment: true,
  });
  t.after(() => mock.restoreAll());

  // 1. Nonexistent Jira issueKey on createCustomLotAndLineage -> 0 SQL writes (no orphan supplier/lot/assembly)
  await assert.rejects(
    () =>
      createCustomLotAndLineage({
        actorAccountId: 'lead-a',
        projectKey: 'PROJA',
        lotCode: 'REL-PRECHECK-1',
        partNumber: '@pa/x',
        partName: 'X',
        status: 'QUARANTINED',
        unitCount: 10,
        unitCostUsd: 20,
        newSupplierName: 'Orphan Check Reg',
        newAssemblyName: 'Orphan Check Svc',
        issueKey: 'PROJA-404',
      }),
    /not found or inaccessible/i,
  );
  assert.equal(db.suppliers.size, 0);
  assert.equal(db.lots.size, 0);
  assert.equal(db.assemblies.size, 0);
  assert.equal(db.writeLog.length, 0);

  // 2. Cross-project issueKey ('PROJB-99') inside PROJA -> 0 SQL writes
  await assert.rejects(
    () =>
      createCustomLotAndLineage({
        actorAccountId: 'lead-a',
        projectKey: 'PROJA',
        lotCode: 'REL-PRECHECK-2',
        partNumber: '@pa/y',
        partName: 'Y',
        status: 'QUARANTINED',
        unitCount: 10,
        unitCostUsd: 20,
        newSupplierName: 'Cross Check Reg',
        issueKey: 'PROJB-99',
      }),
    /belongs to project PROJB/i,
  );
  assert.equal(db.writeLog.length, 0);

  // 3. Invalid assembly standard detected BEFORE writing supplier/lot -> 0 SQL writes
  await assert.rejects(
    () =>
      createCustomLotAndLineage({
        actorAccountId: 'lead-a',
        projectKey: 'PROJA',
        lotCode: 'REL-PRECHECK-3',
        partNumber: '@pa/z',
        partName: 'Z',
        status: 'AT_RISK',
        unitCount: 10,
        unitCostUsd: 20,
        newSupplierName: 'Should Not Exist',
        newAssemblyName: 'Bad Std Svc',
        newAssemblyStandard: 'NOT_A_VALID_STD',
      }),
    ValidationError,
  );
  assert.equal(db.writeLog.length, 0);

  // 4. Valid pre-check passes, then POST /issue fails (500) -> explicit partial warning (not silent fake link)
  const createdWithJiraFail = await createCustomLotAndLineage({
    actorAccountId: 'lead-a',
    projectKey: 'PROJA',
    lotCode: 'REL-GOOD-1',
    partNumber: '@pa/good',
    partName: 'Good Pkg',
    status: 'QUARANTINED',
    unitCount: 50,
    unitCostUsd: 40,
    newSupplierName: 'Verified Reg',
    autoCreateCapa: true,
  });
  assert.equal(createdWithJiraFail.linkedIssueKey, null);
  assert.match(createdWithJiraFail.warning ?? '', /auto-creation failed/i);

  // 5. linkJiraIssueToLot fails cleanly on foreign issue before writing artifacts; succeeds cleanly on valid PROJA-10 (surfacing comment failure honestly)
  const beforeForeignLinkWrites = db.writeLog.length;
  await assert.rejects(
    () =>
      linkJiraIssueToLot({
        actorAccountId: 'lead-a',
        lotId: createdWithJiraFail.lot.id,
        issueKey: 'PROJB-99',
        projectKey: 'PROJA',
      }),
    /belongs to project PROJB/i,
  );
  assert.equal(db.writeLog.length, beforeForeignLinkWrites);

  const validLink = await linkJiraIssueToLot({
    actorAccountId: 'lead-a',
    lotId: createdWithJiraFail.lot.id,
    issueKey: 'PROJA-10',
    projectKey: 'PROJA',
  });
  assert.equal(validLink.issueKey, 'PROJA-10');
  assert.equal(validLink.commented, false);

  // 6. updateLotStatusAction with foreign issueKey rejects BEFORE updating SQL status
  const beforeUpdateWrites = db.writeLog.length;
  await assert.rejects(
    () =>
      uiResolverHandler(
        {
          call: {
            functionKey: 'updateLotStatusAction',
            payload: { lotId: createdWithJiraFail.lot.id, status: 'CLEARED', issueKey: 'PROJB-99' },
          },
          context: { extension: { project: { key: 'PROJA' } } },
        },
        { principal: { accountId: 'lead-a' } },
      ),
    /belongs to project PROJB/i,
  );
  assert.equal(db.writeLog.length, beforeUpdateWrites);
  assert.equal(jiraWrites.length > 0, true);
});

test('Wave 2: Partial 8D spawn reports exact created count and authorized assign/publish flows succeed', async (t) => {
  const { db } = setupWave2Mocks({
    permsByProject: {
      PROJA: { BROWSE_PROJECTS: true, EDIT_ISSUES: true, CREATE_ISSUES: true, ASSIGN_ISSUES: true },
    },
    issues: { 'PROJA-10': { projectKey: 'PROJA' } },
    createmetaProjects: ['PROJA'],
    failCreateIssueAfterCount: 2,
  });
  t.after(() => mock.restoreAll());

  const { lot } = await createCustomLotAndLineage({
    actorAccountId: 'lead-a',
    projectKey: 'PROJA',
    lotCode: 'REL-8D-1',
    partNumber: '@pa/8d',
    partName: '8D Pkg',
    status: 'QUARANTINED',
    unitCount: 40,
    unitCostUsd: 30,
    newSupplierName: 'Sup 8D',
  });

  await assert.rejects(
    () => spawnEightDActionPlan({ actorAccountId: 'lead-a', projectKey: 'GLOBAL', lotId: lot.id }),
    /projectKey is required/i,
  );
  await assert.rejects(
    () => spawnEightDActionPlan({ actorAccountId: 'lead-a', projectKey: 'PROJA', lotId: 'nonexistent-lot' }),
    /not found/i,
  );

  const plan = await uiResolverHandler(
    {
      call: { functionKey: 'spawnEightDPlanAction', payload: { lotId: lot.id } },
      context: { extension: { project: { key: 'PROJA' } } },
    },
    { principal: { accountId: 'lead-a' } },
  ) as { createdKeys: string[]; warning?: string };
  assert.equal(plan.createdKeys.length, 2);
  assert.match(plan.warning ?? '', /Created 2 of 3/i);

  const assignRes = (await uiResolverHandler(
    {
      call: {
        functionKey: 'assignSmeToIssueAction',
        payload: { lotId: lot.id, issueKey: 'PROJA-10', assigneeAccountId: 'sme-1', assigneeName: 'Alice' },
      },
      context: { extension: { project: { key: 'PROJA' } } },
    },
    { principal: { accountId: 'lead-a' } },
  )) as { assigned: boolean; commented: boolean };
  assert.equal(assignRes.assigned, true);
  assert.equal(assignRes.commented, true);

  const dossierRes = (await uiResolverHandler(
    {
      call: { functionKey: 'publishDossierAction', payload: { lotId: lot.id } },
      context: { extension: { project: { key: 'PROJA' } } },
    },
    { principal: { accountId: 'lead-a' } },
  )) as { published: boolean };
  assert.equal(dossierRes.published, true);
  assert.equal(db.lots.get(lot.id)?.project_key, 'PROJA');
});

test('Wave 2: Safe demo reset blocks missing scope, global wipes, unconfirmed overwrites, and cross-project deletes', async (t) => {
  const { db } = setupWave2Mocks({
    permsByProject: {
      PROJA: { EDIT_ISSUES: true, CREATE_ISSUES: true },
      PROJB: { EDIT_ISSUES: true, CREATE_ISSUES: true },
    },
    createmetaProjects: ['PROJA', 'PROJB'],
  });
  t.after(() => mock.restoreAll());

  // Seed unrelated PROJB data and verify it is never touched by PROJA operations
  await upsertSupplier({ id: 'pb-sup', name: 'PB Reg', tier: 'TIER_1', region: 'eu', riskRating: 10 }, 'PROJB');
  await upsertLot(
    {
      id: 'pb-lot',
      lotCode: 'REL-PB-KEEP',
      partNumber: '@pb/keep',
      partName: 'PB Keep',
      supplierId: 'pb-sup',
      status: 'CLEARED',
      unitCount: 500,
      unitCostUsd: 90,
    },
    'PROJB',
  );
  const pbBefore = structuredClone(db.lots.get('pb-lot'));
  db.writeLog = [];

  // 1. Missing / GLOBAL projectKey cannot reset or wipe anything
  await assert.rejects(() => seedRecallScenario({ actorAccountId: 'admin-a', projectKey: undefined }), ValidationError);
  await assert.rejects(() => seedRecallScenario({ actorAccountId: 'admin-a', projectKey: 'GLOBAL' }), ValidationError);
  await assert.rejects(
    () =>
      uiResolverHandler(
        { call: { functionKey: 'seedDemoWorkspace', payload: {} }, context: {} },
        { principal: { accountId: 'admin-a' } },
      ),
    ValidationError,
  );
  assert.equal(db.writeLog.some((q) => q.startsWith('DELETE ')), false);

  // 2. Empty PROJA initializes cleanly on first setup
  const initRes = (await uiResolverHandler(
    {
      call: { functionKey: 'seedDemoWorkspace', payload: {} },
      context: { extension: { project: { key: 'PROJA' } } },
    },
    { principal: { accountId: 'admin-a' } },
  )) as { seededLots: number };
  assert.equal(initRes.seededLots, 4);
  assert.deepEqual(db.lots.get('pb-lot'), pbBefore);

  // 3. Populated PROJA cannot be wiped without confirmReset=true + matching confirmProjectKey
  db.writeLog = [];
  await assert.rejects(
    () =>
      uiResolverHandler(
        {
          call: { functionKey: 'seedDemoWorkspace', payload: {} },
          context: { extension: { project: { key: 'PROJA' } } },
        },
        { principal: { accountId: 'admin-a' } },
      ),
    /confirmReset=true/i,
  );
  await assert.rejects(
    () =>
      uiResolverHandler(
        {
          call: { functionKey: 'seedDemoWorkspace', payload: { confirmReset: true, confirmProjectKey: 'PROJB' } },
          context: { extension: { project: { key: 'PROJA' } } },
        },
        { principal: { accountId: 'admin-a' } },
      ),
    /mismatch/i,
  );
  await assert.rejects(
    () =>
      uiResolverHandler(
        {
          call: {
            functionKey: 'seedDemoWorkspace',
            payload: { projectKey: 'PROJB', confirmReset: true, confirmProjectKey: 'PROJB' },
          },
          context: { extension: { project: { key: 'PROJA' } } },
        },
        { principal: { accountId: 'admin-a' } },
      ),
    /Cross-project request rejected/i,
  );
  assert.equal(db.writeLog.some((q) => q.startsWith('DELETE ')), false);

  // 4. Explicit confirmed reset for PROJA clears only PROJA and leaves PROJB untouched
  const resetRes = (await uiResolverHandler(
    {
      call: {
        functionKey: 'seedDemoWorkspace',
        payload: { confirmReset: true, confirmProjectKey: 'PROJA' },
      },
      context: { extension: { project: { key: 'PROJA' } } },
    },
    { principal: { accountId: 'admin-a' } },
  )) as { seededLots: number };
  assert.equal(resetRes.seededLots, 4);
  assert.deepEqual(db.lots.get('pb-lot'), pbBefore);
});

test('Wave 2.1: Prepared Rovo mutation guard rejects unauthorized, tampered, missing, and foreign contexts before writes', async (t) => {
  setupWave2Mocks({
    permsByProject: {
      PROJA: { EDIT_ISSUES: true },
      PROJB: { EDIT_ISSUES: false },
    },
    issues: {
      'PROJA-10': { projectKey: 'PROJA' },
      'PROJB-20': { projectKey: 'PROJB' },
    },
  });
  t.after(() => mock.restoreAll());

  // 1. Missing runtimeContext or missing/blank runtime principal fails even if payload actor fields exist
  await assert.rejects(
    () =>
      authorizeRovoMutationContext(
        {
          input: { lotId: 'lot-1' },
          context: { principal: { accountId: 'user-a' }, accountId: 'user-a', extension: { projectKey: 'PROJA' } },
        },
        'setLotQuarantineAction',
      ),
    /runtime principal accountId is required/i,
  );
  await assert.rejects(
    () =>
      authorizeRovoMutationContext(
        { input: { lotId: 'lot-1' }, context: { extension: { projectKey: 'PROJA' } } },
        'setLotQuarantineAction',
        {},
      ),
    /runtime principal accountId is required/i,
  );
  await assert.rejects(
    () =>
      authorizeRovoMutationContext(
        { context: { extension: { projectKey: 'PROJA' } } },
        'publishCapaDossierAction',
        { principal: { accountId: '   ' } },
      ),
    /runtime principal accountId is required/i,
  );

  // 2. Missing or GLOBAL projectKey fails closed (never trusts client input.projectKey)
  await assert.rejects(
    () =>
      authorizeRovoMutationContext(
        { input: { projectKey: 'PROJA' }, context: { extension: {} } },
        'setLotQuarantineAction',
        { principal: { accountId: 'user-a' } },
      ),
    /project context is required/i,
  );
  await assert.rejects(
    () =>
      authorizeRovoMutationContext(
        { context: { extension: { projectKey: 'GLOBAL' } } },
        'publishCapaDossierAction',
        { principal: { accountId: 'user-a' } },
      ),
    /project context is required/i,
  );

  // 3. Client-supplied projectKey mismatch rejected
  await assert.rejects(
    () =>
      authorizeRovoMutationContext(
        {
          input: { projectKey: 'PROJB' },
          context: { extension: { projectKey: 'PROJA' } },
        },
        'setLotQuarantineAction',
        { principal: { accountId: 'user-a' } },
      ),
    /Cross-project request rejected/i,
  );

  // 4. Authenticated viewer lacking EDIT_ISSUES in target project rejected
  await assert.rejects(
    () =>
      authorizeRovoMutationContext(
        {
          input: { lotId: 'lot-b' },
          context: { extension: { projectKey: 'PROJB' } },
        },
        'setLotQuarantineAction',
        { principal: { accountId: 'viewer-b' } },
      ),
    /EDIT_ISSUES permission is required/i,
  );

  // 5. Foreign or nonexistent Jira issueKey rejected before mutation
  await assert.rejects(
    () =>
      authorizeRovoMutationContext(
        {
          context: { extension: { projectKey: 'PROJA', issueKey: 'PROJB-20' } },
        },
        'setLotQuarantineAction',
        { principal: { accountId: 'user-a' } },
      ),
    /belongs to project PROJB/i,
  );
  await assert.rejects(
    () =>
      authorizeRovoMutationContext(
        {
          context: { extension: { projectKey: 'PROJA', issueKey: 'PROJA-404' } },
        },
        'setLotQuarantineAction',
        { principal: { accountId: 'user-a' } },
      ),
    /not found or inaccessible/i,
  );

  // 6. Valid authorized Forge runtime principal + project context succeeds cleanly
  const verified = await authorizeRovoMutationContext(
    {
      input: { lotId: 'lot-a' },
      context: { extension: { projectKey: 'PROJA', issueKey: 'PROJA-10' } },
    },
    'setLotQuarantineAction',
    { principal: { accountId: 'user-a' } },
  );
  assert.deepEqual(verified, { actorId: 'user-a', projectKey: 'PROJA', issueKey: 'PROJA-10' });
});

test('Wave 2.1: Multi-step partial SQL and batch failures never silently report success', async (t) => {
  const { db } = setupWave2Mocks({
    permsByProject: {
      PROJA: { EDIT_ISSUES: true, CREATE_ISSUES: true },
      PROJC: { EDIT_ISSUES: true, CREATE_ISSUES: true },
    },
    createmetaProjects: ['PROJA', 'PROJC'],
  });
  t.after(() => mock.restoreAll());

  // 1. Mid-flight failure during upsertAssembly in createCustomLotAndLineage surfaces committed entities
  db.onQueryHook = (query) => {
    if (query.startsWith('INSERT INTO rt_assemblies')) {
      throw new Error('Simulated TiDB timeout on assembly write');
    }
  };
  await assert.rejects(
    () =>
      createCustomLotAndLineage({
        actorAccountId: 'lead-a',
        projectKey: 'PROJA',
        lotCode: 'REL-PART-1',
        partNumber: '@part/1',
        partName: 'Part 1',
        status: 'QUARANTINED',
        unitCount: 10,
        unitCostUsd: 25,
        newSupplierName: 'Partial Sup',
        newAssemblyName: 'Partial Svc',
      }),
    (err: unknown) =>
      err instanceof Error &&
      /Partial write failure in createCustomLotAndLineage at stage "upsertAssembly"/i.test(err.message) &&
      /supplier:/i.test(err.message) &&
      /lot:/i.test(err.message),
  );
  db.onQueryHook = undefined;

  // 2. Partial failure during spawnEightDActionPlan after Jira issue creation surfaces created Jira key
  await upsertLot(
    {
      id: 'part-lot-2',
      lotCode: 'REL-PART-2',
      partNumber: '@part/2',
      partName: 'Part 2',
      supplierId: 'sup-2',
      status: 'QUARANTINED',
      unitCount: 20,
      unitCostUsd: 30,
    },
    'PROJA',
  );
  db.onQueryHook = (query) => {
    if (query.startsWith('INSERT INTO rt_linked_artifacts')) {
      throw new Error('Simulated artifact write error');
    }
  };
  await assert.rejects(
    () =>
      uiResolverHandler(
        {
          call: { functionKey: 'spawnEightDPlanAction', payload: { lotId: 'part-lot-2' } },
          context: { extension: { project: { key: 'PROJA' } } },
        },
        { principal: { accountId: 'lead-a' } },
      ),
    (err: unknown) =>
      err instanceof Error &&
      /Partial write failure in spawnEightDActionPlan at stage "upsertArtifact"/i.test(err.message) &&
      /jiraIssue:PROJA-/i.test(err.message),
  );
  db.onQueryHook = undefined;

  // 3. cascadeHoldLotsAction rejects nonexistent lot IDs cleanly instead of reporting 0-row success
  await assert.rejects(
    () =>
      uiResolverHandler(
        {
          call: { functionKey: 'cascadeHoldLotsAction', payload: { lotIds: ['does-not-exist'] } },
          context: { extension: { project: { key: 'PROJA' } } },
        },
        { principal: { accountId: 'lead-a' } },
      ),
    /No matching package releases found/i,
  );

  // 4. seedRecallScenario failure mid-seed surfaces stage & counts
  db.onQueryHook = (query) => {
    if (query.startsWith('INSERT INTO rt_audit_events')) {
      throw new Error('Audit write failure');
    }
  };
  await assert.rejects(
    () =>
      seedRecallScenario({
        actorAccountId: 'admin-a',
        projectKey: 'PROJC',
      }),
    (err: unknown) =>
      err instanceof Error && /Partial workspace seed failure for PROJC at stage "recordAuditEvents"/i.test(err.message),
  );
  db.onQueryHook = undefined;

  // 5. SBOM webhook batch failure on item #2 never returns 'ok'
  const sbomSecret = await getOrCreateSbomSecret(false, 'PROJA');
  let lotInsertCount = 0;
  db.onQueryHook = (query) => {
    if (query.startsWith('INSERT INTO rt_component_lots')) {
      lotInsertCount += 1;
      if (lotInsertCount === 2) {
        throw new Error('Batch item 2 SQL failure');
      }
    }
  };
  const sbomRes = await ingestSbomWebhook({
    method: 'POST',
    path: '/',
    queryParameters: {},
    headers: { 'x-recalltwin-token': [sbomSecret] },
    body: JSON.stringify({
      projectKey: 'PROJA',
      components: [
        { lotCode: 'SBOM-1', packageName: '@sbom/a', status: 'QUARANTINED' },
        { lotCode: 'SBOM-2', packageName: '@sbom/b', status: 'QUARANTINED' },
      ],
    }),
  } as unknown as Parameters<typeof ingestSbomWebhook>[0]);
  assert.equal(lotInsertCount, 2);
  assert.equal(sbomRes.outputKey, 'error');
});

test('Wave 2.1 Security Review Fixes: SBOM per-project scope, strict input checks, JSON resilience, atomic cascade precheck, and idempotent retry', async (t) => {
  const { db, jiraWrites } = setupWave2Mocks({
    permsByProject: {
      PROJA: { BROWSE_PROJECTS: true, EDIT_ISSUES: true, CREATE_ISSUES: true, ASSIGN_ISSUES: true },
      PROJB: { EDIT_ISSUES: false, CREATE_ISSUES: false, ASSIGN_ISSUES: false },
    },
    issues: {
      'PROJA-10': { projectKey: 'PROJA', summary: 'Gate A' },
      'PROJA-11': { projectKey: 'PROJA', summary: 'Unlinked A' },
    },
    createmetaProjects: ['PROJA'],
  });
  t.after(() => mock.restoreAll());

  // 1. [HIGH-1] Unprivileged { reveal: false } never provisions a secret or returns a token
  const peekUnconfigured = (await uiResolverHandler(
    {
      call: { functionKey: 'getSbomWebhookAction', payload: { reveal: false } },
      context: { extension: { project: { key: 'PROJB' } } },
    },
    { principal: { accountId: 'viewer-b' } },
  )) as { configured?: boolean; token?: string; tokenPreview: string };
  assert.equal(peekUnconfigured.configured, false);
  assert.equal(peekUnconfigured.token, undefined);
  assert.match(peekUnconfigured.tokenPreview, /Not configured/i);

  // 2. [HIGH-1] Project A secret authorizes PROJA ingest only, rejects PROJB and GLOBAL before SQL writes
  const revealedA = (await uiResolverHandler(
    {
      call: { functionKey: 'getSbomWebhookAction', payload: { reveal: true } },
      context: { extension: { project: { key: 'PROJA' } } },
    },
    { principal: { accountId: 'lead-a' } },
  )) as { token?: string; configured?: boolean };
  assert.equal(revealedA.configured, true);
  assert.ok(revealedA.token?.startsWith('PROJA.'));

  db.writeLog = [];
  const crossProjectRes = await ingestSbomWebhook({
    method: 'POST',
    path: '/',
    queryParameters: {},
    headers: { 'x-recalltwin-token': [revealedA.token!] },
    body: JSON.stringify({
      projectKey: 'PROJB',
      lotCode: 'SBOM-CROSS',
      packageName: '@acme/cross',
      status: 'QUARANTINED',
    }),
  } as unknown as Parameters<typeof ingestSbomWebhook>[0]);
  assert.equal(crossProjectRes.outputKey, 'unauthorized');
  assert.equal(db.writeLog.length, 0);

  const globalScopeRes = await ingestSbomWebhook({
    method: 'POST',
    path: '/',
    queryParameters: {},
    headers: { 'x-recalltwin-token': [revealedA.token!] },
    body: JSON.stringify({
      projectKey: 'GLOBAL',
      lotCode: 'SBOM-GLOB',
      packageName: '@acme/glob',
      status: 'QUARANTINED',
    }),
  } as unknown as Parameters<typeof ingestSbomWebhook>[0]);
  assert.equal(globalScopeRes.outputKey, 'bad-request');
  assert.equal(db.writeLog.length, 0);

  // 3. [MEDIUM-3] Non-string SBOM status & invalid UI inputs fail closed cleanly
  assert.throws(
    () =>
      normalizeSbomWebhookPayload({
        projectKey: 'PROJA',
        lotCode: 'REL-BAD-1',
        packageName: '@acme/pkg',
        status: 123,
      }),
    ValidationError,
  );
  await assert.rejects(
    () =>
      uiResolverHandler(
        {
          call: { functionKey: 'getDashboardState', payload: { selectedRootId: 999 } },
          context: { extension: { project: { key: 'PROJA' } } },
        },
        { principal: { accountId: 'lead-a' } },
      ),
    ValidationError,
  );
  await assert.rejects(
    () =>
      uiResolverHandler(
        {
          call: { functionKey: 'publishDossierAction', payload: { spaceKey: '!!!' } },
          context: { extension: { project: { key: 'PROJA' } } },
        },
        { principal: { accountId: 'lead-a' } },
      ),
    /Invalid Confluence spaceKey/i,
  );
  await assert.rejects(
    () =>
      uiResolverHandler(
        {
          call: {
            functionKey: 'updateLotStatusAction',
            payload: { lotId: 'lot-any', status: 'CLEARED', issueKey: 'PROJA-11' },
          },
          context: { extension: { project: { key: 'PROJA' }, issue: { key: 'PROJA-10' } } },
        },
        { principal: { accountId: 'lead-a' } },
      ),
    /does not match active Jira issue/i,
  );

  // 4. [HIGH-2] Idempotent retry of createCustomLotAndLineage completes interrupted creation; duplicate after completion still rejects
  db.onQueryHook = (query) => {
    if (query.startsWith('INSERT INTO rt_assemblies')) {
      throw new Error('Transient SQL timeout');
    }
  };
  await assert.rejects(
    () =>
      createCustomLotAndLineage({
        actorAccountId: 'lead-a',
        projectKey: 'PROJA',
        lotCode: 'REL-RETRY-1',
        partNumber: '@retry/pkg',
        partName: 'Retry Package',
        status: 'QUARANTINED',
        unitCount: 50,
        unitCostUsd: 40,
        newSupplierName: 'Retry Sup',
        newAssemblyName: 'Retry Svc',
      }),
    /Partial write failure/,
  );
  db.onQueryHook = undefined;

  const resumed = await createCustomLotAndLineage({
    actorAccountId: 'lead-a',
    projectKey: 'PROJA',
    lotCode: 'REL-RETRY-1',
    partNumber: '@retry/pkg',
    partName: 'Retry Package',
    status: 'QUARANTINED',
    unitCount: 50,
    unitCostUsd: 40,
    newSupplierName: 'Retry Sup',
    newAssemblyName: 'Retry Svc',
  });
  assert.equal(resumed.lot.lotCode, 'REL-RETRY-1');

  await assert.rejects(
    () =>
      createCustomLotAndLineage({
        actorAccountId: 'lead-a',
        projectKey: 'PROJA',
        lotCode: 'REL-RETRY-1',
        partNumber: '@retry/pkg',
        partName: 'Retry Package',
        status: 'QUARANTINED',
        unitCount: 50,
        unitCostUsd: 40,
        newSupplierName: 'Retry Sup',
      }),
    /already exists/i,
  );

  // 5. [HIGH-3] cascadeHoldLotsAction rejects before mutating valid lot if another ID is missing
  await upsertLot(
    {
      id: 'valid-cleared-lot',
      lotCode: 'REL-VALID-1',
      partNumber: '@valid/pkg',
      partName: 'Valid Pkg',
      supplierId: Array.from(db.suppliers.keys())[0] ?? 'sup-1',
      status: 'CLEARED',
      unitCount: 10,
      unitCostUsd: 20,
    },
    'PROJA',
  );
  db.writeLog = [];
  await assert.rejects(
    () =>
      uiResolverHandler(
        {
          call: {
            functionKey: 'cascadeHoldLotsAction',
            payload: { lotIds: ['valid-cleared-lot', 'missing-lot-id'] },
          },
          context: { extension: { project: { key: 'PROJA' } } },
        },
        { principal: { accountId: 'lead-a' } },
      ),
    /No matching package releases found/i,
  );
  assert.equal(db.lots.get('valid-cleared-lot')?.status, 'CLEARED');
  assert.equal(db.writeLog.length, 0);

  // 6. [MEDIUM-2] assignSmeToIssueAction rejects unlinked issue when lotId is omitted instead of picking arbitrary lot[0]
  jiraWrites.length = 0;
  db.writeLog = [];
  await assert.rejects(
    () =>
      uiResolverHandler(
        {
          call: {
            functionKey: 'assignSmeToIssueAction',
            payload: { issueKey: 'PROJA-11', assigneeAccountId: 'sme-1' },
          },
          context: { extension: { project: { key: 'PROJA' }, issue: { key: 'PROJA-11' } } },
        },
        { principal: { accountId: 'lead-a' } },
      ),
    /lotId is required when assigning owner for unlinked Jira issue/i,
  );
  assert.equal(jiraWrites.length, 0);
  assert.equal(db.writeLog.length, 0);

  // 7. [LOW-1] Offline seed without creatable Jira issue omits fabricated ${scope}-402 artifact
  mock.restoreAll();
  const { db: dbLow } = setupWave2Mocks({
    permsByProject: { PROJD: { EDIT_ISSUES: true, CREATE_ISSUES: true } },
    failCreateIssueAfterCount: 0,
  });
  const seedNoIssue = await seedRecallScenario({
    actorAccountId: 'lead-a',
    projectKey: 'PROJD',
  });
  assert.equal(seedNoIssue.createdIssueKey, null);
  assert.equal(
    Array.from(dbLow.artifacts.values()).some((a) => a.project_key === 'PROJD' && a.external_key === 'PROJD-402'),
    false,
  );

  // 8. [MEDIUM-4] Malformed JSON / error Jira responses in permission check convert cleanly to ValidationError
  mock.restoreAll();
  mock.method(api, 'asUser', () => ({
    requestJira: async () => ({
      ok: true,
      status: 200,
      json: async () => {
        throw new SyntaxError('Unexpected token < in JSON');
      },
    }),
  }));
  await assert.rejects(
    () => requireJiraProjectPermission('PROJA', ['EDIT_ISSUES'], 'malformedTest'),
    ValidationError,
  );
});

test('Wave 2.1 Phase B: Mutating Rovo actions enforce EDIT_ISSUES/ownership, read actions normalize keys, and repository reset requires valid project', async (t) => {
  const { db, jiraWrites } = setupWave2Mocks({
    permsByProject: {
      PROJA: { EDIT_ISSUES: true },
      PROJB: { EDIT_ISSUES: false },
    },
    issues: {
      'PROJA-10': { projectKey: 'PROJA', summary: 'Gate A' },
      'PROJB-20': { projectKey: 'PROJB', summary: 'Gate B' },
    },
  });
  t.after(() => mock.restoreAll());

  await upsertSupplier({ id: 'ra-sup', name: 'Rovo Sup A', tier: 'TIER_1', region: 'us', riskRating: 50 }, 'PROJA');
  await upsertLot(
    {
      id: 'ra-lot',
      lotCode: 'REL-ROVO-1',
      partNumber: '@rovo/pkg',
      partName: 'Rovo Pkg',
      supplierId: 'ra-sup',
      status: 'QUARANTINED',
      unitCount: 40,
      unitCostUsd: 25,
    },
    'PROJA',
  );
  await upsertSupplier({ id: 'rb-sup', name: 'Rovo Sup B', tier: 'TIER_1', region: 'us', riskRating: 50 }, 'PROJB');
  await upsertLot(
    {
      id: 'rb-lot',
      lotCode: 'REL-ROVO-B',
      partNumber: '@rovo/b',
      partName: 'Rovo B',
      supplierId: 'rb-sup',
      status: 'QUARANTINED',
      unitCount: 40,
      unitCostUsd: 25,
    },
    'PROJB',
  );

  // 1. Unauthorized setLotQuarantineAction produces zero SQL writes and zero Jira writes
  db.writeLog = [];
  jiraWrites.length = 0;
  const unauthQuarantine = await setLotQuarantineAction(
    {
      input: { lotId: 'rb-lot', status: 'CLEARED', reason: 'Bypass try' },
      context: { extension: { projectKey: 'PROJB', issueKey: 'PROJB-20' } },
    },
    { principal: { accountId: 'viewer-b' } },
  );
  assert.equal(unauthQuarantine.success, false);
  assert.match(unauthQuarantine.message, /EDIT_ISSUES permission is required/i);
  assert.equal(db.lots.get('rb-lot')?.status, 'QUARANTINED');
  assert.equal(db.writeLog.length, 0);
  assert.equal(jiraWrites.length, 0);

  // Client-supplied projectKey without extension context fails closed
  const clientSpoofQuarantine = await setLotQuarantineAction(
    {
      input: { projectKey: 'PROJA', lotId: 'ra-lot', status: 'CLEARED', reason: 'Spoof' },
      context: { extension: {} },
    },
    { principal: { accountId: 'lead-a' } },
  );
  assert.equal(clientSpoofQuarantine.success, false);
  assert.equal(db.lots.get('ra-lot')?.status, 'QUARANTINED');

  // Foreign issueKey inside authorized project context is rejected before SQL mutation or comment
  const crossIssueQuarantine = await setLotQuarantineAction(
    {
      input: { lotId: 'ra-lot', status: 'CLEARED', reason: 'Cross issue', issueKey: 'PROJB-20' },
      context: { extension: { projectKey: 'PROJA' } },
    },
    { principal: { accountId: 'lead-a' } },
  );
  assert.equal(crossIssueQuarantine.success, false);
  assert.match(crossIssueQuarantine.message, /belongs to project PROJB/i);
  assert.equal(db.lots.get('ra-lot')?.status, 'QUARANTINED');
  assert.equal(jiraWrites.length, 0);

  // 2. Unauthorized publishCapaDossierAction produces zero Confluence publishes and zero SQL writes
  const unauthDossier = await publishCapaDossierAction(
    {
      input: { lotId: 'rb-lot' },
      context: { extension: { projectKey: 'PROJB' } },
    },
    { principal: { accountId: 'viewer-b' } },
  );
  assert.equal(unauthDossier.success, false);
  assert.match(unauthDossier.message, /EDIT_ISSUES permission is required/i);
  assert.equal(db.writeLog.length, 0);
  assert.equal(jiraWrites.length, 0);

  // Invalid Confluence spaceKey fails closed cleanly before publishing
  const badSpaceDossier = await publishCapaDossierAction(
    {
      input: { lotId: 'ra-lot', spaceKey: '!' },
      context: { extension: { projectKey: 'PROJA' } },
    },
    { principal: { accountId: 'lead-a' } },
  );
  assert.equal(badSpaceDossier.success, false);
  assert.match(badSpaceDossier.message, /Invalid Confluence spaceKey/i);
  assert.equal(jiraWrites.length, 0);

  // 3. Authorized Rovo quarantine & dossier publish succeed cleanly with audit/Jira/Confluence actions
  const okQuarantine = await setLotQuarantineAction(
    {
      input: { lotId: 'ra-lot', status: 'CLEARED', reason: 'Verified rollback complete' },
      context: { extension: { projectKey: 'PROJA', issueKey: 'PROJA-10' } },
    },
    { principal: { accountId: 'lead-a' } },
  );
  assert.equal(okQuarantine.success, true);
  assert.equal(db.lots.get('ra-lot')?.status, 'CLEARED');
  assert.ok(jiraWrites.includes('POST /rest/api/3/issue/PROJA-10/comment'));

  const okDossier = await publishCapaDossierAction(
    {
      input: { lotId: 'ra-lot', spaceKey: 'ENG' },
      context: { extension: { projectKey: 'PROJA' } },
    },
    { principal: { accountId: 'lead-a' } },
  );
  assert.equal(okDossier.success, true);
  assert.ok(jiraWrites.includes('POST /wiki/api/v2/pages'));

  // 4. recommendUnloadedSmeAction rejects invalid/GLOBAL/cross-project keys
  const badSme = await recommendUnloadedSmeAction(
    {
      input: { projectKey: '!@#' },
      context: { principal: { accountId: 'lead-a' } },
    },
    { principal: { accountId: 'lead-a' } },
  );
  assert.equal(badSme.success, false);
  assert.match(badSme.message, /Valid non-GLOBAL Jira projectKey is required/i);

  const crossSme = await recommendUnloadedSmeAction(
    {
      input: { projectKey: 'PROJB' },
      context: { principal: { accountId: 'lead-a' }, extension: { projectKey: 'PROJA' } },
    },
    { principal: { accountId: 'lead-a' } },
  );
  assert.equal(crossSme.success, false);
  assert.match(crossSme.message, /Cross-project request rejected/i);

  // 5. Direct clearWorkspaceRecords rejects missing, malformed, and GLOBAL scope and isolates by project while preserving audits
  for (const invalidScope of [undefined as unknown as string, '', '   ', 'GLOBAL', 'global', 'PROJA; DROP', '!@#']) {
    await assert.rejects(() => clearWorkspaceRecords(invalidScope), ValidationError);
  }
  await recordAuditEvent('ra-lot', 'lead-a', 'CUSTOM_HIST', 'Historical check before reset', 'PROJA');
  const auditsBeforeReset = db.audits.filter((a) => a.project_key === 'PROJA').length;
  await clearWorkspaceRecords('proja');
  assert.equal(db.lots.has('ra-lot'), false);
  assert.equal(db.lots.get('rb-lot')?.status, 'QUARANTINED');
  assert.equal(db.audits.filter((a) => a.project_key === 'PROJA').length, auditsBeforeReset);
});

test('Wave 2.1 Phase C: seedRecallScenario preserves historical audits across reset and records WORKSPACE_RESET', async (t) => {
  const { db } = setupWave2Mocks({
    permsByProject: {
      PROJA: { EDIT_ISSUES: true, CREATE_ISSUES: true },
      PROJB: { EDIT_ISSUES: true, CREATE_ISSUES: true },
    },
    createmetaProjects: ['PROJA', 'PROJB'],
  });
  t.after(() => mock.restoreAll());

  // Seed PROJA and PROJB initially
  await seedRecallScenario({ actorAccountId: 'admin-a', projectKey: 'PROJA' });
  await seedRecallScenario({ actorAccountId: 'admin-b', projectKey: 'PROJB' });
  await recordAuditEvent('proja-lot-402', 'auditor-a', 'PRE_RESET_CHECK', 'Preserved historical record', 'PROJA');

  const projaAuditsBefore = db.audits.filter((a) => a.project_key === 'PROJA').length;
  const projbLotsBefore = Array.from(db.lots.values()).filter((l) => l.project_key === 'PROJB').length;

  // Reset PROJA with confirmation
  await seedRecallScenario({
    actorAccountId: 'reset-actor',
    projectKey: 'PROJA',
    confirmReset: true,
    confirmProjectKey: 'PROJA',
  });

  const projaAuditsAfter = db.audits.filter((a) => a.project_key === 'PROJA');
  assert.ok(projaAuditsAfter.some((a) => a.action_type === 'PRE_RESET_CHECK' && a.detail === 'Preserved historical record'));
  const resetEvt = projaAuditsAfter.find((a) => a.action_type === 'WORKSPACE_RESET');
  assert.ok(resetEvt);
  assert.equal(resetEvt.actor_account_id, 'reset-actor');
  assert.equal(resetEvt.project_key, 'PROJA');
  assert.match(resetEvt.detail, /PROJA/);
  assert.match(resetEvt.detail, /reset-actor/);
  assert.equal(projaAuditsAfter.length, projaAuditsBefore + 3); // WORKSPACE_RESET + 2 seed audit events
  assert.equal(Array.from(db.lots.values()).filter((l) => l.project_key === 'PROJB').length, projbLotsBefore);
});

test('Wave 2.2: Forge Rovo two-arg (payload, runtimeContext) authorization, conflict rejection, and failed-reset audit preservation', async (t) => {
  const { db, jiraWrites } = setupWave2Mocks({
    permsByProject: {
      PROJA: { EDIT_ISSUES: true, CREATE_ISSUES: true },
      PROJB: { EDIT_ISSUES: false, CREATE_ISSUES: false },
    },
    issues: {
      'PROJA-10': { projectKey: 'PROJA', summary: 'Gate A' },
      'PROJB-20': { projectKey: 'PROJB', summary: 'Gate B' },
    },
    createmetaProjects: ['PROJA'],
  });
  t.after(() => mock.restoreAll());

  await upsertSupplier({ id: 'w22-sup-a', name: 'W22 Sup A', tier: 'TIER_1', region: 'us', riskRating: 60 }, 'PROJA');
  await upsertLot(
    {
      id: 'w22-lot-a',
      lotCode: 'REL-W22-A',
      partNumber: '@w22/a',
      partName: 'W22 Pkg A',
      supplierId: 'w22-sup-a',
      status: 'AT_RISK',
      unitCount: 15,
      unitCostUsd: 30,
    },
    'PROJA',
  );
  await upsertSupplier({ id: 'w22-sup-b', name: 'W22 Sup B', tier: 'TIER_1', region: 'us', riskRating: 60 }, 'PROJB');
  await upsertLot(
    {
      id: 'w22-lot-b',
      lotCode: 'REL-W22-B',
      partNumber: '@w22/b',
      partName: 'W22 Pkg B',
      supplierId: 'w22-sup-b',
      status: 'QUARANTINED',
      unitCount: 20,
      unitCostUsd: 30,
    },
    'PROJB',
  );

  // 1. Live Forge runtime spoofing defense:
  // Missing runtimeContext (undefined) fails EVEN when payload actor fields (principal & accountId) are populated
  db.writeLog = [];
  jiraWrites.length = 0;
  const missingRuntimeForQuarantine = await setLotQuarantineAction({
    lotId: 'w22-lot-a',
    status: 'QUARANTINED',
    reason: 'Payload-only actor spoof',
    context: { principal: { accountId: 'lead-a' }, accountId: 'lead-a', jira: { projectKey: 'PROJA', issueKey: 'PROJA-10' } },
  });
  assert.equal(missingRuntimeForQuarantine.success, false);
  assert.match(missingRuntimeForQuarantine.message, /runtime principal accountId is required/i);
  assert.equal(db.lots.get('w22-lot-a')?.status, 'AT_RISK');
  assert.equal(db.writeLog.length, 0);
  assert.equal(jiraWrites.length, 0);

  const missingRuntimeForDossier = await publishCapaDossierAction({
    lotId: 'w22-lot-a',
    context: { principal: { accountId: 'lead-a' }, accountId: 'lead-a', jira: { projectKey: 'PROJA' } },
  });
  assert.equal(missingRuntimeForDossier.success, false);
  assert.match(missingRuntimeForDossier.message, /runtime principal accountId is required/i);
  assert.equal(db.writeLog.length, 0);
  assert.equal(jiraWrites.length, 0);

  // Empty runtimeContext overrides spoofed payload.context.principal
  const spoofedRuntimePrincipal = await setLotQuarantineAction(
    {
      lotId: 'w22-lot-a',
      status: 'QUARANTINED',
      reason: 'Spoof attempt',
      context: { principal: { accountId: 'lead-a' }, jira: { projectKey: 'PROJA', issueKey: 'PROJA-10' } },
    },
    {},
  );
  assert.equal(spoofedRuntimePrincipal.success, false);
  assert.match(spoofedRuntimePrincipal.message, /runtime principal accountId is required/i);
  assert.equal(db.lots.get('w22-lot-a')?.status, 'AT_RISK');
  assert.equal(db.writeLog.length, 0);
  assert.equal(jiraWrites.length, 0);

  // Conflicting principals between runtimeContext and payload.context rejected with zero side effects
  const conflictingPrincipals = await publishCapaDossierAction(
    {
      lotId: 'w22-lot-a',
      context: { principal: { accountId: 'other-user' }, jira: { projectKey: 'PROJA' } },
    },
    { principal: { accountId: 'lead-a' } },
  );
  assert.equal(conflictingPrincipals.success, false);
  assert.match(conflictingPrincipals.message, /Conflicting principal accountId/i);
  assert.equal(db.writeLog.length, 0);
  assert.equal(jiraWrites.length, 0);

  // Conflicting platform context projects and conflicting context issueKeys rejected with zero side effects
  const conflictingProjects = await setLotQuarantineAction(
    {
      lotId: 'w22-lot-a',
      status: 'QUARANTINED',
      reason: 'Conflict test',
      context: { jira: { projectKey: 'PROJA' }, extension: { projectKey: 'PROJB' } },
    },
    { principal: { accountId: 'lead-a' } },
  );
  assert.equal(conflictingProjects.success, false);
  assert.match(conflictingProjects.message, /Conflicting Jira project keys/i);
  assert.equal(db.writeLog.length, 0);

  const conflictingIssues = await setLotQuarantineAction(
    {
      lotId: 'w22-lot-a',
      status: 'QUARANTINED',
      reason: 'Issue conflict',
      context: { jira: { issueKey: 'PROJA-10' }, issueKey: 'PROJB-20' },
    },
    { principal: { accountId: 'lead-a' } },
  );
  assert.equal(conflictingIssues.success, false);
  assert.match(conflictingIssues.message, /Conflicting Jira issue keys/i);
  assert.equal(db.writeLog.length, 0);

  // Malformed or GLOBAL jira.projectKey fails closed with zero side effects
  for (const badProj of ['GLOBAL', 'PROJA!']) {
    const badRes = await setLotQuarantineAction(
      {
        lotId: 'w22-lot-a',
        status: 'QUARANTINED',
        reason: 'Bad proj',
        context: { jira: { projectKey: badProj } },
      },
      { principal: { accountId: 'lead-a' } },
    );
    assert.equal(badRes.success, false);
    assert.match(badRes.message, /Authoritative Jira project context is required/i);
    assert.equal(db.writeLog.length, 0);
  }

  // Unauthorized viewer in live issue-only Rovo context (PROJB-20) produces zero SQL/Confluence/Jira side effects
  const unauthIssueOnlyDossier = await publishCapaDossierAction(
    {
      lotId: 'w22-lot-b',
      context: { cloudId: 'cloud-1', issueKey: 'PROJB-20' },
    },
    { principal: { accountId: 'viewer-b' } },
  );
  assert.equal(unauthIssueOnlyDossier.success, false);
  assert.match(unauthIssueOnlyDossier.message, /EDIT_ISSUES permission is required/i);
  assert.equal(db.writeLog.length, 0);
  assert.equal(jiraWrites.length, 0);

  // 2. Authorized two-arg Forge Rovo calls with live top-level inputs + context.issueKey (derived PROJA) and context.jira succeed
  const liveQuarantineOk = await setLotQuarantineAction(
    {
      lotId: 'w22-lot-a',
      status: 'QUARANTINED',
      reason: 'Live Rovo containment confirmed',
      context: { cloudId: 'cloud-1', issueKey: 'PROJA-10' },
    },
    { principal: { accountId: 'lead-a' } },
  );
  assert.equal(liveQuarantineOk.success, true);
  assert.equal(db.lots.get('w22-lot-a')?.status, 'QUARANTINED');
  assert.ok(jiraWrites.includes('POST /rest/api/3/issue/PROJA-10/comment'));

  const liveDossierOk = await publishCapaDossierAction(
    {
      lotId: 'w22-lot-a',
      spaceKey: 'ENG',
      context: { cloudId: 'cloud-1', jira: { projectKey: 'PROJA', issueKey: 'PROJA-10' } },
    },
    { principal: { accountId: 'lead-a' } },
  );
  assert.equal(liveDossierOk.success, true);
  assert.ok(jiraWrites.includes('POST /wiki/api/v2/pages'));

  // 3. Failed mid-seed during confirmed reset preserves historical audit trail AND WORKSPACE_RESET event
  await recordAuditEvent('w22-lot-a', 'lead-a', 'PRE_FAIL_AUDIT', 'Historical entry must survive failed reset', 'PROJA');
  const probLotsBefore = Array.from(db.lots.values()).filter((l) => l.project_key === 'PROJB').length;

  db.onQueryHook = (query) => {
    if (query.startsWith('INSERT INTO rt_assemblies')) {
      throw new Error('Simulated assembly write outage mid-reset');
    }
  };
  await assert.rejects(
    () =>
      seedRecallScenario({
        actorAccountId: 'reset-fail-actor',
        projectKey: 'PROJA',
        confirmReset: true,
        confirmProjectKey: 'PROJA',
      }),
    (err: unknown) =>
      err instanceof Error &&
      /Partial workspace seed failure for PROJA at stage "upsertAssemblies"/i.test(err.message) &&
      /"suppliers":3/i.test(err.message),
  );
  db.onQueryHook = undefined;

  const projaAuditsAfterFail = db.audits.filter((a) => a.project_key === 'PROJA');
  assert.ok(projaAuditsAfterFail.some((a) => a.action_type === 'PRE_FAIL_AUDIT'));
  const preservedResetEvt = projaAuditsAfterFail.find(
    (a) => a.action_type === 'WORKSPACE_RESET' && a.actor_account_id === 'reset-fail-actor',
  );
  assert.ok(preservedResetEvt);
  assert.equal(preservedResetEvt.project_key, 'PROJA');
  assert.equal(Array.from(db.lots.values()).filter((l) => l.project_key === 'PROJB').length, probLotsBefore);
});

test('Wave 2.2 Project-Key Strictness: fetchAuthorizedJiraIssueRaw rejects missing, GLOBAL, non-string, and malformed project keys with zero mutations', async (t) => {
  const { db, jiraWrites } = setupWave2Mocks({
    permsByProject: {
      PROJA: { EDIT_ISSUES: true },
    },
    issues: {
      'PROJA-1': { projectKey: ' proja ', summary: 'Valid trimmed lowercase' },
      'PROJA-2': { projectKey: undefined, summary: 'Missing project key' },
      'PROJA-3': { projectKey: '   ', summary: 'Blank project key' },
      'PROJA-4': { projectKey: 'GLOBAL', summary: 'GLOBAL project key' },
      'PROJA-5': { projectKey: 'PROJA!', summary: 'Punctuated project key' },
      'PROJA-6': { projectKey: 'PROJA; DROP', summary: 'Space/punctuation project key' },
      'PROJA-7': { projectKey: '123', summary: 'Numeric-leading key' },
      'PROJA-8': { projectKey: 123, summary: 'Non-string key' },
      'PROJA-9': { projectKey: 'ABCDEFGHIJKLMNOPQRSTU', summary: 'Over-length 21 chars' },
    },
  });
  t.after(() => mock.restoreAll());

  await upsertSupplier({ id: 'strict-sup', name: 'Strict Sup', tier: 'TIER_1', region: 'us', riskRating: 50 }, 'PROJA');
  await upsertLot(
    {
      id: 'strict-lot',
      lotCode: 'REL-STRICT-1',
      partNumber: '@strict/pkg',
      partName: 'Strict Pkg',
      supplierId: 'strict-sup',
      status: 'AT_RISK',
      unitCount: 10,
      unitCostUsd: 20,
    },
    'PROJA',
  );

  // 1. Valid trimmed lowercase Jira issue project key (' proja ') normalizes to 'PROJA' cleanly
  const validTarget = await verifyJiraIssueTarget('PROJA-1', 'PROJA');
  assert.equal(validTarget.projectKey, 'PROJA');

  // 2. Missing, blank, GLOBAL, malformed, over-length, and non-string Jira project keys fail closed
  const invalidIssueKeys = ['PROJA-2', 'PROJA-3', 'PROJA-4', 'PROJA-5', 'PROJA-6', 'PROJA-7', 'PROJA-8', 'PROJA-9'];
  for (const issueKey of invalidIssueKeys) {
    await assert.rejects(
      () => verifyJiraIssueTarget(issueKey, 'PROJA'),
      /does not expose a valid Jira project scope/i,
    );

    db.writeLog = [];
    jiraWrites.length = 0;

    // Issue-only Rovo quarantine fails closed with zero SQL/Jira mutations
    const quarantineRes = await setLotQuarantineAction(
      {
        lotId: 'strict-lot',
        status: 'QUARANTINED',
        reason: 'Must fail closed on malformed Jira project key',
        context: { cloudId: 'cloud-1', issueKey },
      },
      { principal: { accountId: 'lead-a' } },
    );
    assert.equal(quarantineRes.success, false);
    assert.match(quarantineRes.message, /does not expose a valid Jira project scope/i);
    assert.equal(db.lots.get('strict-lot')?.status, 'AT_RISK');
    assert.equal(db.writeLog.length, 0);
    assert.equal(jiraWrites.length, 0);

    // Issue-only Rovo dossier publish fails closed with zero Confluence/SQL mutations
    const dossierRes = await publishCapaDossierAction(
      {
        lotId: 'strict-lot',
        spaceKey: 'ENG',
        context: { cloudId: 'cloud-1', issueKey },
      },
      { principal: { accountId: 'lead-a' } },
    );
    assert.equal(dossierRes.success, false);
    assert.match(dossierRes.message, /does not expose a valid Jira project scope/i);
    assert.equal(db.writeLog.length, 0);
    assert.equal(jiraWrites.length, 0);
  }

  // 3. Valid Jira project key succeeds end-to-end across both handlers
  const okQuarantine = await setLotQuarantineAction(
    {
      lotId: 'strict-lot',
      status: 'QUARANTINED',
      reason: 'Valid normalized Jira issue scope',
      context: { cloudId: 'cloud-1', issueKey: 'PROJA-1' },
    },
    { principal: { accountId: 'lead-a' } },
  );
  assert.equal(okQuarantine.success, true);
  assert.equal(db.lots.get('strict-lot')?.status, 'QUARANTINED');

  const okDossier = await publishCapaDossierAction(
    {
      lotId: 'strict-lot',
      spaceKey: 'ENG',
      context: { cloudId: 'cloud-1', issueKey: 'PROJA-1' },
    },
    { principal: { accountId: 'lead-a' } },
  );
  assert.equal(okDossier.success, true);
  assert.ok(jiraWrites.includes('POST /wiki/api/v2/pages'));
});

test('Wave 2.3: Rovo read actions enforce authoritative project context, BROWSE_PROJECTS, and zero GLOBAL fallback or cross-project disclosure', async (t) => {
  const { db } = setupWave2Mocks({
    permsByProject: {
      PROJA: { BROWSE_PROJECTS: true, EDIT_ISSUES: true },
      PROJB: { BROWSE_PROJECTS: false, EDIT_ISSUES: false },
    },
    issues: {
      'PROJA-10': { projectKey: 'PROJA', summary: 'Gate A' },
      'PROJB-20': { projectKey: 'PROJB', summary: 'REL-ROVO-B foreign hold' },
      'MOVED-1': { projectKey: 'PROJB', summary: 'Moved to PROJB' },
    },
  });
  t.after(() => mock.restoreAll());

  // Seed GLOBAL, PROJA, and PROJB data to prove GLOBAL fallback and cross-project reads cannot occur
  await upsertSupplier({ id: 'g-sup', name: 'Global Sup', tier: 'TIER_1', region: 'us', riskRating: 80 }, 'GLOBAL');
  await upsertLot(
    {
      id: 'glob-lot',
      lotCode: 'REL-GLOB-READ',
      partNumber: '@glob/read',
      partName: 'Global Secret Pkg',
      supplierId: 'g-sup',
      status: 'QUARANTINED',
      unitCount: 100,
      unitCostUsd: 50,
    },
    'GLOBAL',
  );
  await upsertSupplier({ id: 'ra-sup', name: 'Rovo Sup A', tier: 'TIER_1', region: 'us', riskRating: 50 }, 'PROJA');
  await upsertLot(
    {
      id: 'ra-lot',
      lotCode: 'REL-ROVO-A',
      partNumber: '@rovo/a',
      partName: 'Rovo Pkg A',
      supplierId: 'ra-sup',
      status: 'QUARANTINED',
      unitCount: 40,
      unitCostUsd: 25,
    },
    'PROJA',
  );
  await upsertSupplier({ id: 'rb-sup', name: 'Rovo Sup B', tier: 'TIER_1', region: 'eu', riskRating: 90 }, 'PROJB');
  await upsertLot(
    {
      id: 'rb-lot',
      lotCode: 'REL-ROVO-B',
      partNumber: '@rovo/b',
      partName: 'Secret Foreign Pkg B',
      supplierId: 'rb-sup',
      status: 'QUARANTINED',
      unitCount: 500,
      unitCostUsd: 100,
    },
    'PROJB',
  );

  let sqlQueryCount = 0;
  db.onQueryHook = () => {
    sqlQueryCount += 1;
  };

  // 1. Authorized reads succeed under platform project context and issue-only Jira context
  const okTrace = await traceLotBlastRadiusAction({
    input: { targetId: 'ra-lot' },
    context: { extension: { projectKey: 'PROJA' } },
  });
  assert.equal(okTrace.success, true);
  assert.match(okTrace.message, /severity/i);

  const okTraceJiraCtx = await traceLotBlastRadiusAction({
    input: { targetId: 'ra-lot' },
    context: { jira: { projectKey: 'PROJA' } },
  });
  assert.equal(okTraceJiraCtx.success, true);

  const okTraceIssueOnly = await traceLotBlastRadiusAction({
    input: { targetId: 'ra-lot' },
    context: { issueKey: 'PROJA-10' },
  });
  assert.equal(okTraceIssueOnly.success, true);

  const okSim = await simulateQuarantineAction({
    input: { lotId: 'ra-lot', scenario: 'QUARANTINE_NOW' },
    context: { extension: { projectKey: 'PROJA' } },
  });
  assert.equal(okSim.success, true);

  const okClearanceCtx = await checkLotClearanceAction({
    input: { issueKey: 'PROJA-10' },
    context: { extension: { projectKey: 'PROJA' } },
  });
  assert.equal(okClearanceCtx.success, true);

  const okClearanceVerifiedIssue = await checkLotClearanceAction({
    input: { issueKey: 'PROJA-10' },
    context: {},
  });
  assert.equal(okClearanceVerifiedIssue.success, true);

  // 2. Unauthorized reads (lacking BROWSE_PROJECTS on PROJB) fail closed with ZERO SQL queries & zero disclosure
  sqlQueryCount = 0;
  const unauthTrace = await traceLotBlastRadiusAction({
    input: { targetId: 'rb-lot' },
    context: { extension: { projectKey: 'PROJB' } },
  });
  assert.equal(unauthTrace.success, false);
  assert.match(unauthTrace.message, /BROWSE_PROJECTS permission is required/i);
  assert.equal(unauthTrace.message.includes('REL-ROVO-B'), false);
  assert.equal(sqlQueryCount, 0);

  const unauthSim = await simulateQuarantineAction({
    input: { lotId: 'rb-lot', scenario: 'QUARANTINE_NOW' },
    context: { extension: { projectKey: 'PROJB' } },
  });
  assert.equal(unauthSim.success, false);
  assert.match(unauthSim.message, /BROWSE_PROJECTS permission is required/i);
  assert.equal(sqlQueryCount, 0);

  const unauthClearance = await checkLotClearanceAction({
    input: { issueKey: 'PROJB-20' },
    context: { extension: { projectKey: 'PROJB' } },
  });
  assert.equal(unauthClearance.success, false);
  assert.match(unauthClearance.message, /BROWSE_PROJECTS permission is required/i);
  assert.equal(sqlQueryCount, 0);

  // Issue-only caller resolution for PROJB-20 (lacking BROWSE_PROJECTS) or moved MOVED-1 -> fails closed before SQL
  const unauthMovedClearance = await checkLotClearanceAction({
    input: { issueKey: 'MOVED-1' },
    context: {},
  });
  assert.equal(unauthMovedClearance.success, false);
  assert.match(unauthMovedClearance.message, /BROWSE_PROJECTS permission is required/i);
  assert.equal(sqlQueryCount, 0);

  const unauthSme = await recommendUnloadedSmeAction(
    {
      context: { extension: { projectKey: 'PROJB' } },
    },
    { principal: { accountId: 'viewer-b' } },
  );
  assert.equal(unauthSme.success, false);
  assert.match(unauthSme.message, /BROWSE_PROJECTS permission is required/i);
  assert.equal(sqlQueryCount, 0);

  // 3. Missing platform context fails closed with ZERO GLOBAL fallback and NEVER trusts caller projectKey/prefix alone
  const missingTrace = await traceLotBlastRadiusAction({
    input: { targetId: 'glob-lot' },
    context: {},
  });
  assert.equal(missingTrace.success, false);
  assert.match(missingTrace.message, /Authoritative Jira project context is required/i);
  assert.equal(missingTrace.message.includes('REL-GLOB-READ'), false);
  assert.equal(sqlQueryCount, 0);

  const callerOnlyTrace = await traceLotBlastRadiusAction({
    input: { targetId: 'ra-lot', projectKey: 'PROJA' },
    context: {},
  });
  assert.equal(callerOnlyTrace.success, false);
  assert.match(callerOnlyTrace.message, /Authoritative Jira project context is required/i);
  assert.equal(sqlQueryCount, 0);

  const missingSim = await simulateQuarantineAction({
    input: { lotId: 'glob-lot', scenario: 'QUARANTINE_NOW' },
    context: {},
  });
  assert.equal(missingSim.success, false);
  assert.match(missingSim.message, /Authoritative Jira project context is required/i);
  assert.equal(sqlQueryCount, 0);

  const callerOnlySim = await simulateQuarantineAction({
    input: { lotId: 'ra-lot', scenario: 'QUARANTINE_NOW', projectKey: 'PROJA' },
    context: {},
  });
  assert.equal(callerOnlySim.success, false);
  assert.match(callerOnlySim.message, /Authoritative Jira project context is required/i);
  assert.equal(sqlQueryCount, 0);

  // Prefix-only issueKey NOT accessible/found in Jira fails closed BEFORE any SQL read
  const unverifiableClearance = await checkLotClearanceAction({
    input: { issueKey: 'PROJA-404' },
    context: {},
  });
  assert.equal(unverifiableClearance.success, false);
  assert.match(unverifiableClearance.message, /not found or inaccessible/i);
  assert.equal(sqlQueryCount, 0);

  // 4. Malformed, GLOBAL, and conflicting project keys fail closed before SQL
  for (const badProj of ['GLOBAL', 'PROJA!', 123 as unknown as string]) {
    const res = await traceLotBlastRadiusAction({
      input: { targetId: 'ra-lot' },
      context: { extension: { projectKey: badProj } },
    });
    assert.equal(res.success, false);
    assert.match(res.message, /Authoritative Jira project context is required/i);
    assert.equal(sqlQueryCount, 0);
  }

  const ctxConflict = await traceLotBlastRadiusAction({
    input: { targetId: 'ra-lot' },
    context: { jira: { projectKey: 'PROJA' }, extension: { projectKey: 'PROJB' } },
  });
  assert.equal(ctxConflict.success, false);
  assert.match(ctxConflict.message, /Conflicting Jira project keys/i);
  assert.equal(sqlQueryCount, 0);

  const crossInputSim = await simulateQuarantineAction({
    input: { lotId: 'ra-lot', scenario: 'QUARANTINE_NOW', projectKey: 'PROJB' },
    context: { extension: { projectKey: 'PROJA' } },
  });
  assert.equal(crossInputSim.success, false);
  assert.match(crossInputSim.message, /Cross-project request rejected/i);
  assert.equal(sqlQueryCount, 0);

  // Empty input.projectKey cannot mask top-level payload.projectKey override
  const sneakyTopProj = await traceLotBlastRadiusAction({
    input: { targetId: 'ra-lot', projectKey: '' },
    projectKey: 'PROJB',
    context: { extension: { projectKey: 'PROJA' } },
  });
  assert.equal(sneakyTopProj.success, false);
  assert.match(sneakyTopProj.message, /Cross-project request rejected/i);
  assert.equal(sqlQueryCount, 0);

  // 5. Foreign lot ID inside authorized PROJA reads zero PROJB data, and UI runMcpToolPreview enforces BROWSE_PROJECTS
  const crossLotFromProja = await traceLotBlastRadiusAction({
    input: { targetId: 'rb-lot' },
    context: { extension: { projectKey: 'PROJA' } },
  });
  assert.equal(crossLotFromProja.success, false);
  assert.equal(crossLotFromProja.message.includes('REL-ROVO-B'), false);
  assert.equal(crossLotFromProja.message.includes('Secret Foreign Pkg B'), false);

  const mcpUnauthorized = (await uiResolverHandler(
    {
      call: { functionKey: 'runMcpToolPreview', payload: { toolKey: 'trace-lot-blast-radius', input: { targetId: 'rb-lot' } } },
      context: { extension: { project: { key: 'PROJB' } } },
    },
    { principal: { accountId: 'viewer-b' } },
  )) as { success: boolean; message: string };
  assert.equal(mcpUnauthorized.success, false);
  assert.match(mcpUnauthorized.message, /BROWSE_PROJECTS permission is required/i);
});

test('Wave 2.4: SME recommendation enforces runtime principal, authoritative project/issue context, BROWSE_PROJECTS, and zero site-wide Jira or global KVS access', async (t) => {
  const { db, jiraReadLog, kvsGetLog, twgCallLog } = setupWave2Mocks({
    permsByProject: {
      PROJA: { BROWSE_PROJECTS: true },
      PROJB: { BROWSE_PROJECTS: false },
    },
    issues: {
      'PROJA-10': { projectKey: 'PROJA', summary: 'Gate A' },
      'PROJB-20': { projectKey: 'PROJB', summary: 'Gate B' },
      'MOVED-1': { projectKey: 'PROJB', summary: 'Moved to PROJB' },
    },
    assignableUsersByProject: {
      PROJA: [{ accountId: 'sme-a1', displayName: 'Alice PROJA' }],
      PROJB: [{ accountId: 'sme-b1', displayName: 'Bob Secret PROJB' }],
    },
    kvsValues: {
      'twg:activeConnectionId': 'conn-global-secret',
      'twg:lastSyncSummary': '2026-12-09 | Synced 99 secret PROJB records to Teamwork Graph.',
    },
  });
  t.after(() => mock.restoreAll());

  let sqlQueryCount = 0;
  db.onQueryHook = () => {
    sqlQueryCount += 1;
  };

  // 1. Missing runtimeContext OR spoofed payload.context.accountId / principal fails closed with zero Jira/TWG/KVS calls
  const noRuntime = await recommendUnloadedSmeAction({
    context: { accountId: 'lead-a', principal: { accountId: 'lead-a' }, extension: { projectKey: 'PROJA' } },
  });
  assert.equal(noRuntime.success, false);
  assert.match(noRuntime.message, /runtime principal accountId is required/i);
  assert.equal(noRuntime.data, undefined);
  assert.equal(jiraReadLog.length, 0);
  assert.equal(twgCallLog.length, 0);
  assert.equal(kvsGetLog.length, 0);
  assert.equal(sqlQueryCount, 0);

  const conflictActor = await recommendUnloadedSmeAction(
    {
      context: { accountId: 'spoof-user', extension: { projectKey: 'PROJA' } },
    },
    { principal: { accountId: 'lead-a' } },
  );
  assert.equal(conflictActor.success, false);
  assert.match(conflictActor.message, /Conflicting principal accountId/i);
  assert.equal(conflictActor.data, undefined);
  assert.equal(jiraReadLog.length, 0);
  assert.equal(twgCallLog.length, 0);
  assert.equal(kvsGetLog.length, 0);

  // 2. Missing platform project context AND caller-only input.projectKey fail closed with zero Jira/TWG/KVS access
  const missingCtx = await recommendUnloadedSmeAction({ context: {} }, { principal: { accountId: 'lead-a' } });
  assert.equal(missingCtx.success, false);
  assert.match(missingCtx.message, /Authoritative Jira project context is required/i);
  assert.equal(missingCtx.data, undefined);
  assert.equal(jiraReadLog.length, 0);
  assert.equal(twgCallLog.length, 0);
  assert.equal(kvsGetLog.length, 0);

  const callerOnlyProj = await recommendUnloadedSmeAction(
    { input: { projectKey: 'PROJA' }, context: {} },
    { principal: { accountId: 'lead-a' } },
  );
  assert.equal(callerOnlyProj.success, false);
  assert.match(callerOnlyProj.message, /Authoritative Jira project context is required/i);
  assert.equal(callerOnlyProj.data, undefined);
  assert.equal(jiraReadLog.length, 0);
  assert.equal(twgCallLog.length, 0);
  assert.equal(kvsGetLog.length, 0);

  // 3. GLOBAL, malformed, and conflicting project contexts fail closed with zero Jira/TWG/KVS access
  for (const badProj of ['GLOBAL', 'PROJA!']) {
    const badRes = await recommendUnloadedSmeAction(
      { context: { extension: { projectKey: badProj } } },
      { principal: { accountId: 'lead-a' } },
    );
    assert.equal(badRes.success, false);
    assert.equal(badRes.data, undefined);
    assert.equal(jiraReadLog.length, 0);
    assert.equal(twgCallLog.length, 0);
    assert.equal(kvsGetLog.length, 0);
  }

  const conflictProj = await recommendUnloadedSmeAction(
    { context: { jira: { projectKey: 'PROJA' }, extension: { projectKey: 'PROJB' } } },
    { principal: { accountId: 'lead-a' } },
  );
  assert.equal(conflictProj.success, false);
  assert.match(conflictProj.message, /Conflicting Jira project keys/i);
  assert.equal(conflictProj.data, undefined);
  assert.equal(jiraReadLog.length, 0);
  assert.equal(kvsGetLog.length, 0);

  // 4. Unauthorized context (PROJB lacking BROWSE_PROJECTS) and moved issue MOVED-1 fail closed before Jira/TWG/KVS reads
  const unauthProj = await recommendUnloadedSmeAction(
    { context: { extension: { projectKey: 'PROJB' } } },
    { principal: { accountId: 'viewer-b' } },
  );
  assert.equal(unauthProj.success, false);
  assert.match(unauthProj.message, /BROWSE_PROJECTS permission is required/i);
  assert.equal(unauthProj.data, undefined);
  assert.equal(unauthProj.message.includes('Bob Secret PROJB'), false);
  assert.equal(jiraReadLog.length, 0);
  assert.equal(twgCallLog.length, 0);
  assert.equal(kvsGetLog.length, 0);

  const unauthMovedIssue = await recommendUnloadedSmeAction(
    { context: { issueKey: 'MOVED-1' } },
    { principal: { accountId: 'viewer-b' } },
  );
  assert.equal(unauthMovedIssue.success, false);
  assert.match(unauthMovedIssue.message, /BROWSE_PROJECTS permission is required/i);
  assert.equal(unauthMovedIssue.data, undefined);
  assert.equal(jiraReadLog.length, 0);
  assert.equal(twgCallLog.length, 0);
  assert.equal(kvsGetLog.length, 0);

  // 5. Direct fetchTeamworkContext refuses missing/GLOBAL scope before any KVS read or site-wide Jira query
  for (const badScope of [undefined, '', 'GLOBAL', 'PROJA; DROP']) {
    await assert.rejects(
      () => fetchTeamworkContext('lead-a', 'cloud-1', badScope),
      ValidationError,
    );
  }
  assert.equal(jiraReadLog.length, 0);
  assert.equal(twgCallLog.length, 0);
  assert.equal(kvsGetLog.length, 0);

  // 6. Valid authorized platform project context AND issue-only context succeed, scoped to PROJA with ZERO global KVS exposure
  const okProj = await recommendUnloadedSmeAction(
    { context: { extension: { projectKey: 'PROJA' } } },
    { principal: { accountId: 'lead-a' } },
  );
  assert.equal(okProj.success, true);
  assert.match(okProj.message, /Alice PROJA/);
  const okData = okProj.data as {
    rankedSmes: Array<{ accountId: string }>;
    connectorConnected: boolean;
    lastSyncSummary: string | null;
  };
  assert.equal(okData.rankedSmes[0]?.accountId, 'sme-a1');
  assert.equal(okData.connectorConnected, false);
  assert.equal(okData.lastSyncSummary, null);
  assert.equal(kvsGetLog.length, 0);
  assert.ok(jiraReadLog.length >= 2);
  assert.ok(
    jiraReadLog.every((p) => {
      const decoded = decodeURIComponent(p);
      return decoded.includes('project=PROJA') || decoded.includes('project = "PROJA"');
    }),
  );
  assert.equal(jiraReadLog.some((p) => p.includes('/users/search')), false);

  jiraReadLog.length = 0;
  twgCallLog.length = 0;
  const okIssueOnly = await recommendUnloadedSmeAction(
    { context: { issueKey: 'PROJA-10' } },
    { principal: { accountId: 'lead-a' } },
  );
  assert.equal(okIssueOnly.success, true);
  assert.match(okIssueOnly.message, /Alice PROJA/);
  assert.equal(kvsGetLog.length, 0);
  assert.equal(twgCallLog.length, 1);
  assert.equal(twgCallLog[0].variables.userId, 'ari:cloud:identity::user/lead-a');
  assert.ok(jiraReadLog.length >= 2);
  assert.ok(
    jiraReadLog.every((p) => {
      const decoded = decodeURIComponent(p);
      return decoded.includes('project=PROJA') || decoded.includes('project = "PROJA"');
    }),
  );

  // 7. UI runMcpToolPreview for recommend-unloaded-sme works for authorized PROJA and rejects unauthorized PROJB
  const mcpOk = (await uiResolverHandler(
    {
      call: { functionKey: 'runMcpToolPreview', payload: { toolKey: 'recommend-unloaded-sme', input: { projectKey: 'PROJA' } } },
      context: { extension: { project: { key: 'PROJA' } } },
    },
    { principal: { accountId: 'lead-a' } },
  )) as { success: boolean; message: string };
  assert.equal(mcpOk.success, true);
  assert.match(mcpOk.message, /Alice PROJA/);

  const mcpDenied = (await uiResolverHandler(
    {
      call: { functionKey: 'runMcpToolPreview', payload: { toolKey: 'recommend-unloaded-sme' } },
      context: { extension: { project: { key: 'PROJB' } } },
    },
    { principal: { accountId: 'viewer-b' } },
  )) as { success: boolean; message: string; data?: unknown };
  assert.equal(mcpDenied.success, false);
  assert.match(mcpDenied.message, /BROWSE_PROJECTS permission is required/i);
  assert.equal(mcpDenied.data, undefined);
  assert.equal(kvsGetLog.length, 0);
});

test('Wave 2.5: Project-scoped TWG status restores dashboard status cleanly without global leakage, cross-project reads, or SME regression', async (t) => {
  const { db, kvsStore, kvsGetLog, kvsSetLog, setObjectsLog } = setupWave2Mocks({
    permsByProject: {
      PROJA: { BROWSE_PROJECTS: true, EDIT_ISSUES: true },
      PROJB: { BROWSE_PROJECTS: true, EDIT_ISSUES: true },
      PROJC: { BROWSE_PROJECTS: false, EDIT_ISSUES: false },
    },
    assignableUsersByProject: {
      PROJA: [{ accountId: 'sme-a1', displayName: 'Alice PROJA' }],
      PROJB: [{ accountId: 'sme-b1', displayName: 'Bob PROJB' }],
    },
    kvsValues: {
      // Legacy global status seeded in KVS MUST NOT be exposed or migrated to any project
      'twg:lastSyncSummary': '2026-01-01 | Legacy global sync summary that must never leak',
      'twg:projectStatus:PROJC': {
        connected: true,
        lastSyncSummary: '2026-12-09 | Secret PROJC sync status',
        updatedAt: '2026-12-09T00:00:00.000Z',
      },
    },
  });
  t.after(() => mock.restoreAll());

  await upsertSupplier({ id: 'pa-sup', name: 'Sup A', tier: 'TIER_1', region: 'us', riskRating: 50 }, 'PROJA');
  await upsertLot(
    {
      id: 'pa-lot',
      lotCode: 'REL-PA-TWG',
      partNumber: '@pa/twg',
      partName: 'PA Twg',
      supplierId: 'pa-sup',
      status: 'QUARANTINED',
      unitCount: 100,
      unitCostUsd: 50,
    },
    'PROJA',
  );

  // 1. Disconnected / legacy-only project state: PROJA has not synced yet and no global connection exists
  kvsGetLog.length = 0;
  const legacyOnlyDash = (await uiResolverHandler(
    {
      call: { functionKey: 'getDashboardState', payload: {} },
      context: { extension: { project: { key: 'PROJA' } } },
    },
    { principal: { accountId: 'lead-a' } },
  )) as { twg: { connectorConnected: boolean; lastSyncSummary: string | null } };
  assert.equal(legacyOnlyDash.twg.connectorConnected, false);
  assert.equal(legacyOnlyDash.twg.lastSyncSummary, null);
  assert.equal(kvsGetLog.includes('twg:activeConnectionId'), false);
  assert.equal(kvsGetLog.includes('twg:lastSyncSummary'), false);
  const allowedDashKvsKeys = new Set(['twg:projectStatus:PROJA', 'policy:vulngate:PROJA']);
  assert.ok(kvsGetLog.every((k) => allowedDashKvsKeys.has(k)));
  assert.ok(kvsGetLog.includes('twg:projectStatus:PROJA'));

  // Running sync while disconnected records disconnected status in PROJA only
  const disconnectedSync = (await uiResolverHandler(
    {
      call: { functionKey: 'syncTwgConnector', payload: {} },
      context: { extension: { project: { key: 'PROJA' } } },
    },
    { principal: { accountId: 'lead-a' } },
  )) as { synced: boolean };
  assert.equal(disconnectedSync.synced, false);
  assert.equal((await readProjectTwgStatus('PROJA')).connected, false);
  assert.equal((await readProjectTwgStatus('PROJA')).lastSyncSummary, null);

  // 2. Connect TWG app connector (does NOT write twg:lastSyncSummary) and sync PROJA
  const origLegacySummary = kvsStore.get('twg:lastSyncSummary');
  await handleConnectionChange({ action: 'CREATED', connectionId: 'conn-site-1' });
  assert.equal(kvsStore.get('twg:activeConnectionId'), 'conn-site-1');
  assert.equal(kvsStore.get('twg:lastSyncSummary'), origLegacySummary);

  // Add legacy global connection ID check: even BEFORE PROJA syncs, PROJB never sees legacy global status
  const probBeforeSync = (await uiResolverHandler(
    {
      call: { functionKey: 'getDashboardState', payload: {} },
      context: { extension: { project: { key: 'PROJB' } } },
    },
    { principal: { accountId: 'lead-b' } },
  )) as { twg: { connectorConnected: boolean; lastSyncSummary: string | null } };
  assert.equal(probBeforeSync.twg.connectorConnected, false);
  assert.equal(probBeforeSync.twg.lastSyncSummary, null);

  kvsSetLog.length = 0;
  setObjectsLog.length = 0;
  const okSync = (await uiResolverHandler(
    {
      call: { functionKey: 'syncTwgConnector', payload: {} },
      context: { extension: { project: { key: 'PROJA' } } },
    },
    { principal: { accountId: 'lead-a' } },
  )) as { synced: boolean; accepted: number; syncHealth: string };
  assert.equal(okSync.synced, false);
  assert.equal(okSync.accepted, 0);
  assert.equal(okSync.syncHealth, 'DISABLED');
  assert.equal(setObjectsLog.length, 0);
  assert.equal(kvsSetLog.some((entry) => entry.key === 'twg:lastSyncSummary'), false);
  assert.equal(kvsSetLog.some((entry) => entry.key === 'twg:projectStatus:PROJA'), true);

  // 3. Dashboard read for PROJA restores Connected status & explicit DISABLED summary (not stuck on Pending setup or false Synced claim)
  kvsGetLog.length = 0;
  const connectedDash = (await uiResolverHandler(
    {
      call: { functionKey: 'getDashboardState', payload: {} },
      context: { extension: { project: { key: 'PROJA' } } },
    },
    { principal: { accountId: 'lead-a' } },
  )) as { projectKey: string; twg: { connectorConnected: boolean; syncHealth?: string; lastSyncSummary: string | null } };
  assert.equal(connectedDash.projectKey, 'PROJA');
  assert.equal(connectedDash.twg.connectorConnected, true);
  assert.equal(connectedDash.twg.syncHealth, 'DISABLED');
  assert.match(connectedDash.twg.lastSyncSummary ?? '', /disabled pending verified project ACL/i);
  const allowedConnectedKeys = new Set(['twg:projectStatus:PROJA', 'policy:vulngate:PROJA', 'twg:connectionEpoch']);
  assert.ok(kvsGetLog.every((k) => allowedConnectedKeys.has(k)));
  assert.ok(kvsGetLog.includes('twg:projectStatus:PROJA'));
  assert.ok(kvsGetLog.includes('twg:connectionEpoch'));
  assert.equal(kvsGetLog.includes('twg:activeConnectionId'), false);
  assert.equal(kvsGetLog.includes('twg:lastSyncSummary'), false);

  // Cross-project isolation: PROJB dashboard remains disconnected & unaffected by PROJA sync
  kvsGetLog.length = 0;
  const probAfterProjaSync = (await uiResolverHandler(
    {
      call: { functionKey: 'getDashboardState', payload: {} },
      context: { extension: { project: { key: 'PROJB' } } },
    },
    { principal: { accountId: 'lead-b' } },
  )) as { projectKey: string; twg: { connectorConnected: boolean; lastSyncSummary: string | null } };
  assert.equal(probAfterProjaSync.projectKey, 'PROJB');
  assert.equal(probAfterProjaSync.twg.connectorConnected, false);
  assert.equal(probAfterProjaSync.twg.lastSyncSummary, null);
  const allowedProjbKeys = new Set(['twg:projectStatus:PROJB', 'policy:vulngate:PROJB']);
  assert.ok(kvsGetLog.every((k) => allowedProjbKeys.has(k)));
  assert.ok(kvsGetLog.includes('twg:projectStatus:PROJB'));

  // 4. Missing-context, GLOBAL, cross-project payload override, and unauthorized PROJC reads fail closed with zero KVS/SQL reads
  let sqlQueryCount = 0;
  db.onQueryHook = () => {
    sqlQueryCount += 1;
  };
  kvsGetLog.length = 0;

  await assert.rejects(
    () =>
      uiResolverHandler(
        { call: { functionKey: 'getDashboardState', payload: {} }, context: {} },
        { principal: { accountId: 'lead-a' } },
      ),
    /Authoritative Jira project context is required/i,
  );
  await assert.rejects(
    () =>
      uiResolverHandler(
        {
          call: { functionKey: 'getDashboardState', payload: {} },
          context: { extension: { project: { key: 'GLOBAL' } } },
        },
        { principal: { accountId: 'lead-a' } },
      ),
    /Authoritative Jira project context is required/i,
  );
  await assert.rejects(
    () =>
      uiResolverHandler(
        {
          call: { functionKey: 'getDashboardState', payload: { projectKey: 'PROJC' } },
          context: { extension: { project: { key: 'PROJA' } } },
        },
        { principal: { accountId: 'lead-a' } },
      ),
    /Cross-project request rejected/i,
  );
  await assert.rejects(
    () =>
      uiResolverHandler(
        {
          call: { functionKey: 'getDashboardState', payload: {} },
          context: { extension: { project: { key: 'PROJC' } } },
        },
        { principal: { accountId: 'viewer-c' } },
      ),
    /BROWSE_PROJECTS permission is required/i,
  );
  await assert.rejects(() => readProjectTwgStatus(undefined), ValidationError);
  await assert.rejects(() => readProjectTwgStatus('GLOBAL'), ValidationError);
  assert.equal(kvsGetLog.length, 0);
  assert.equal(sqlQueryCount, 0);

  // Sync without non-GLOBAL projectKey skips project KVS writes and does NOT touch legacy global summary
  kvsSetLog.length = 0;
  await syncLotsToTeamworkGraph([], undefined, 'GLOBAL');
  assert.equal(kvsSetLog.length, 0);

  // 5. Wave 2.4 SME recommendation security preserved: never reads even PROJA's projectStatus KVS or global KVS
  kvsGetLog.length = 0;
  const smeRes = await recommendUnloadedSmeAction(
    { context: { extension: { projectKey: 'PROJA' } } },
    { principal: { accountId: 'lead-a' } },
  );
  assert.equal(smeRes.success, true);
  const smeData = smeRes.data as { connectorConnected: boolean; lastSyncSummary: string | null };
  assert.equal(smeData.connectorConnected, false);
  assert.equal(smeData.lastSyncSummary, null);
  assert.equal(kvsGetLog.length, 0);
});

test('Wave 2.7: TWG ACL containment blocks EVERYONE publication and handles sync states, DELETED invalidation, and cross-project isolation', async (t) => {
  let setObjectsMode: 'SUCCESS' | 'PARTIAL' | 'FAIL' | 'THROW' = 'SUCCESS';
  const { setObjectsLog, kvsGetLog } = setupWave2Mocks({
    permsByProject: {
      PROJA: { BROWSE_PROJECTS: true, EDIT_ISSUES: true },
      PROJB: { BROWSE_PROJECTS: true, EDIT_ISSUES: true },
    },
    setObjectsHandler: async (req) => {
      if (setObjectsMode === 'THROW') {
        throw new Error('TWG service unavailable');
      }
      if (setObjectsMode === 'PARTIAL') {
        return {
          success: false,
          results: {
            accepted: req.objects.slice(0, 1).map((o) => ({ key: String(o.id ?? '') })),
            rejected: req.objects.slice(1).map((o) => ({ key: String(o.id ?? '') })),
          },
        };
      }
      if (setObjectsMode === 'FAIL') {
        return {
          success: false,
          results: {
            accepted: [],
            rejected: req.objects.map((o) => ({ key: String(o.id ?? '') })),
          },
        };
      }
      return {
        success: true,
        results: {
          accepted: req.objects.map((o) => ({ key: String(o.id ?? '') })),
          rejected: [],
        },
      };
    },
  });
  t.after(() => mock.restoreAll());

  const lotsA = [
    {
      id: 'lot-a1',
      lotCode: 'LOT-A1',
      partNumber: '@pa/cap',
      partName: 'Cap A',
      supplierId: 'sup-a1',
      status: 'AT_RISK' as const,
      unitCount: 100,
      unitCostUsd: 10,
    },
    {
      id: 'lot-a2',
      lotCode: 'LOT-A2',
      partNumber: '@pa/res',
      partName: 'Res A',
      supplierId: 'sup-a1',
      status: 'CLEARED' as const,
      unitCount: 50,
      unitCostUsd: 5,
    },
  ];
  const lotsB = [
    {
      id: 'lot-b1',
      lotCode: 'LOT-B1',
      partNumber: '@pb/mcu',
      partName: 'MCU B',
      supplierId: 'sup-b1',
      status: 'CLEARED' as const,
      unitCount: 80,
      unitCostUsd: 40,
    },
  ];

  await handleConnectionChange({ action: 'CREATED', connectionId: 'conn-epoch-1' });

  // 1. Default ingestion is fail-closed: zero graph.setObjects calls, zero EVERYONE publications, explicit DISABLED state
  const disabledRes = await syncLotsToTeamworkGraph(lotsA, undefined, 'PROJA');
  assert.equal(disabledRes.synced, false);
  assert.equal(disabledRes.accepted, 0);
  assert.equal(disabledRes.syncHealth, 'DISABLED');
  assert.match(disabledRes.message, /disabled pending verified project ACL/i);
  assert.equal(setObjectsLog.length, 0);
  const disabledStatus = await readProjectTwgStatus('PROJA');
  assert.equal(disabledStatus.connected, true);
  assert.equal(disabledStatus.syncHealth, 'DISABLED');

  // 2. Passing EVERYONE or non-USER principals is strictly rejected with zero setObjects calls
  await assert.rejects(
    () =>
      syncLotsToTeamworkGraph(lotsA, undefined, 'PROJA', {
        scopedPrincipals: [{ type: 'EVERYONE' } as unknown as { type: 'USER'; atlassianAccountId: string }],
      }),
    /EVERYONE Teamwork Graph ACLs are forbidden/i,
  );
  await assert.rejects(
    () =>
      syncLotsToTeamworkGraph(lotsA, undefined, 'PROJA', {
        scopedPrincipals: [{ type: 'USER', atlassianAccountId: '  ' }],
      }),
    ValidationError,
  );
  assert.equal(setObjectsLog.length, 0);

  // 3. Explicit USER-scoped sync succeeds with zero EVERYONE ACLs; Project B sync succeeds independently
  setObjectsMode = 'SUCCESS';
  const successA = await syncLotsToTeamworkGraph(lotsA, undefined, 'PROJA', {
    scopedPrincipals: [{ type: 'USER', atlassianAccountId: 'lead-a' }],
  });
  assert.equal(successA.synced, true);
  assert.equal(successA.accepted, 2);
  assert.equal(successA.rejected, 0);
  assert.equal(successA.syncHealth, 'SYNCED');
  assert.equal(setObjectsLog.length, 1);
  assert.equal(JSON.stringify(setObjectsLog[0]).includes('EVERYONE'), false);

  const successB = await syncLotsToTeamworkGraph(lotsB, undefined, 'PROJB', {
    scopedPrincipals: [{ type: 'USER', atlassianAccountId: 'lead-b' }],
  });
  assert.equal(successB.synced, true);
  assert.equal(successB.syncHealth, 'SYNCED');

  // 4. Partial sync preserves counts and sets syncHealth = PARTIAL (not synced = true)
  setObjectsMode = 'PARTIAL';
  const partialA = await syncLotsToTeamworkGraph(lotsA, undefined, 'PROJA', {
    scopedPrincipals: [{ type: 'USER', atlassianAccountId: 'lead-a' }],
  });
  assert.equal(partialA.synced, false);
  assert.equal(partialA.accepted, 1);
  assert.equal(partialA.rejected, 1);
  assert.equal(partialA.syncHealth, 'PARTIAL');
  assert.equal((await readProjectTwgStatus('PROJA')).syncHealth, 'PARTIAL');

  // 5. Explicit failure and thrown exception both set syncHealth = FAILED and never overwrite Project B
  setObjectsMode = 'FAIL';
  const failA = await syncLotsToTeamworkGraph(lotsA, undefined, 'PROJA', {
    scopedPrincipals: [{ type: 'USER', atlassianAccountId: 'lead-a' }],
  });
  assert.equal(failA.synced, false);
  assert.equal(failA.accepted, 0);
  assert.equal(failA.rejected, 2);
  assert.equal(failA.syncHealth, 'FAILED');
  assert.equal((await readProjectTwgStatus('PROJA')).syncHealth, 'FAILED');
  assert.equal((await readProjectTwgStatus('PROJB')).syncHealth, 'SYNCED');

  setObjectsMode = 'THROW';
  const throwA = await syncLotsToTeamworkGraph(lotsA, undefined, 'PROJA', {
    scopedPrincipals: [{ type: 'USER', atlassianAccountId: 'lead-a' }],
  });
  assert.equal(throwA.synced, false);
  assert.equal(throwA.accepted, 0);
  assert.equal(throwA.rejected, 2);
  assert.equal(throwA.syncHealth, 'FAILED');
  assert.match(throwA.message, /Teamwork Graph sync failed: TWG service unavailable/);
  assert.equal((await readProjectTwgStatus('PROJA')).syncHealth, 'FAILED');
  assert.equal((await readProjectTwgStatus('PROJB')).syncHealth, 'SYNCED');

  // 6. Connector DELETED invalidates previously synced PROJB status immediately, and a new CREATED epoch does not resurrect it
  await handleConnectionChange({ action: 'DELETED', connectionId: 'conn-epoch-1' });
  const dashBAfterDelete = (await uiResolverHandler(
    {
      call: { functionKey: 'getDashboardState', payload: {} },
      context: { extension: { project: { key: 'PROJB' } } },
    },
    { principal: { accountId: 'lead-b' } },
  )) as { twg: { connectorConnected: boolean; syncHealth?: string; lastSyncSummary: string | null } };
  assert.equal(dashBAfterDelete.twg.connectorConnected, false);
  assert.equal(dashBAfterDelete.twg.syncHealth, 'DISCONNECTED');
  assert.equal(dashBAfterDelete.twg.lastSyncSummary, null);

  await handleConnectionChange({ action: 'CREATED', connectionId: 'conn-epoch-2' });
  assert.equal((await readProjectTwgStatus('PROJB')).connected, false);
  assert.equal((await readProjectTwgStatus('PROJB')).syncHealth, 'DISCONNECTED');

  // 7. Wave 2.4 SME action continues doing zero KVS reads
  kvsGetLog.length = 0;
  const smeCheck = await recommendUnloadedSmeAction(
    { context: { extension: { projectKey: 'PROJA' } } },
    { principal: { accountId: 'lead-a' } },
  );
  assert.equal(smeCheck.success, true);
  assert.equal(kvsGetLog.length, 0);
});

test('Wave 2.7: runSimulation and listAuditEventsAction enforce authoritative project scope and BROWSE_PROJECTS with zero SQL reads on rejection', async (t) => {
  const { db } = setupWave2Mocks({
    permsByProject: {
      PROJA: { BROWSE_PROJECTS: true, EDIT_ISSUES: false },
      PROJB: { BROWSE_PROJECTS: false, EDIT_ISSUES: false },
    },
  });
  t.after(() => mock.restoreAll());

  await upsertSupplier({ id: 'pa-sup', name: 'Sup A', tier: 'TIER_1', region: 'us', riskRating: 30 }, 'PROJA');
  await upsertLot(
    {
      id: 'pa-lot',
      lotCode: 'LOT-PA',
      partNumber: '@pa/ic',
      partName: 'PA IC',
      supplierId: 'pa-sup',
      status: 'AT_RISK',
      unitCount: 50,
      unitCostUsd: 20,
    },
    'PROJA',
  );
  await recordAuditEvent('pa-lot', 'lead-a', 'STATUS_CHANGE', 'Project A audit', 'PROJA');

  let sqlQueryCount = 0;
  db.onQueryHook = () => {
    sqlQueryCount += 1;
  };

  for (const functionKey of ['runSimulation', 'listAuditEventsAction'] as const) {
    // Missing project context
    await assert.rejects(
      () =>
        uiResolverHandler(
          { call: { functionKey, payload: {} }, context: {} },
          { principal: { accountId: 'viewer-a' } },
        ),
      /Authoritative Jira project context is required/i,
    );
    // GLOBAL project context
    await assert.rejects(
      () =>
        uiResolverHandler(
          { call: { functionKey, payload: {} }, context: { extension: { project: { key: 'GLOBAL' } } } },
          { principal: { accountId: 'viewer-a' } },
        ),
      /Authoritative Jira project context is required/i,
    );
    // Cross-project payload.projectKey
    await assert.rejects(
      () =>
        uiResolverHandler(
          { call: { functionKey, payload: { projectKey: 'PROJB' } }, context: { extension: { project: { key: 'PROJA' } } } },
          { principal: { accountId: 'viewer-a' } },
        ),
      /Cross-project request rejected/i,
    );
    // Non-string payload.projectKey
    await assert.rejects(
      () =>
        uiResolverHandler(
          { call: { functionKey, payload: { projectKey: 123 } }, context: { extension: { project: { key: 'PROJA' } } } },
          { principal: { accountId: 'viewer-a' } },
        ),
      /projectKey must be a string/i,
    );
    // Unauthorized BROWSE_PROJECTS = false
    await assert.rejects(
      () =>
        uiResolverHandler(
          { call: { functionKey, payload: {} }, context: { extension: { project: { key: 'PROJB' } } } },
          { principal: { accountId: 'viewer-b' } },
        ),
      /BROWSE_PROJECTS permission is required/i,
    );
  }
  assert.equal(sqlQueryCount, 0);

  // Authorized viewer with BROWSE_PROJECTS=true and EDIT_ISSUES=false succeeds
  const simRes = (await uiResolverHandler(
    { call: { functionKey: 'runSimulation', payload: { scenario: 'REROUTE_BACKUP' } }, context: { extension: { project: { key: 'PROJA' } } } },
    { principal: { accountId: 'viewer-a' } },
  )) as { targetLotId: string; scenario: string };
  assert.equal(simRes.targetLotId, 'pa-lot');
  assert.equal(simRes.scenario, 'REROUTE_BACKUP');

  const auditRes = (await uiResolverHandler(
    { call: { functionKey: 'listAuditEventsAction', payload: { limit: 10, offset: 0 } }, context: { extension: { project: { key: 'PROJA' } } } },
    { principal: { accountId: 'viewer-a' } },
  )) as { events: Array<{ lot_id: string; detail: string }>; totalCount: number };
  assert.equal(auditRes.events.some((e) => e.lot_id === 'pa-lot' && e.detail === 'Project A audit'), true);
});
