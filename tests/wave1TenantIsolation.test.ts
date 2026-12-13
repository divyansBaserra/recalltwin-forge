import test, { mock } from 'node:test';
import assert from 'node:assert/strict';
import api from '@forge/api';
import { kvs } from '@forge/kvs';
import { sql, UpdateQueryResponse } from '@forge/sql';
import { normalizeProjectKey, ValidationError } from '../src/domain/validation';
import { checkLotClearanceAction, setLotQuarantineAction } from '../src/handlers/rovoActions';
import { validateReleaseGateTransition } from '../src/handlers/jiraGovernance';
import { uiResolverHandler } from '../src/handlers/uiResolver';
import { createCustomLotAndLineage, spawnEightDActionPlan } from '../src/services/lotService';
import {
  didConditionalUpdateMatchRow,
  findLinkedArtifactScopeByIssueKey,
  listAuditEventsPage,
  loadGraphDataset,
  resolveNodeIdByQuery,
  updateLotStatus,
  upsertArtifact,
  upsertAssembly,
  upsertEdge,
  upsertLot,
  upsertSupplier,
} from '../src/storage/repository';

interface SupRec {
  id: string;
  name: string;
  tier: 'TIER_1' | 'TIER_2';
  region: string;
  risk_rating: number;
  backup_supplier_id: string | null;
  max_weekly_capacity_units: number | null;
  project_key: string;
}

interface LotRec {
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

interface AsmRec {
  id: string;
  name: string;
  product_line: string;
  regulated_standard: 'PCI_DSS_4_0' | 'SOC2_TYPE_II' | 'ISO_27001' | 'FDA_21_CFR_820' | 'ISO_26262' | 'AS9100';
  sla_penalty_per_day_usd: number;
  project_key: string;
}

interface EdgeRec {
  edge_key: string;
  source_id: string;
  target_id: string;
  relation: 'SUPPLIES' | 'INSTALLED_IN' | 'GOVERNED_BY_SOP' | 'TRACKED_IN_JIRA' | 'BLOCKS_GOAL';
  project_key: string;
}

interface ArtRec {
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

interface AuditRec {
  id: string;
  lot_id: string;
  actor_account_id: string;
  action_type: string;
  detail: string;
  created_at: string;
  project_key: string;
}

class MemoryForgeSql {
  suppliers = new Map<string, SupRec>();
  lots = new Map<string, LotRec>();
  assemblies = new Map<string, AsmRec>();
  edges = new Map<string, EdgeRec>();
  artifacts = new Map<string, ArtRec>();
  identities = new Map<string, Record<string, unknown>>();
  audits: AuditRec[] = [];
  queries: string[] = [];
  onBeforeUpdate?: (query: string, params: unknown[]) => void;
  onUpdateOverride?: (query: string, params: unknown[]) => { rows: unknown } | undefined;

  private updateResponse(affectedRows: number, info = ''): { rows: UpdateQueryResponse } {
    return {
      rows: {
        affectedRows,
        fieldCount: 0,
        info,
        insertId: 0,
        serverStatus: 0,
        warningStatus: 0,
      },
    };
  }

  prepare(statement: string) {
    const query = statement.replace(/\s+/g, ' ').trim();
    this.queries.push(query);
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

  private duplicateKeyError(id: string): Error & { context: { debug: { code: string; errno: number; message: string } } } {
    const msg = `Duplicate entry '${id}' for key 'PRIMARY'`;
    const err = new Error(msg) as Error & { context: { debug: { code: string; errno: number; message: string } } };
    err.context = { debug: { code: 'ER_DUP_ENTRY', errno: 1062, message: msg } };
    return err;
  }

  private run(query: string, params: unknown[]): { rows: unknown } {
    assert.equal(/\bIN\s*\(\s*\?\s*,\s*'GLOBAL'\s*\)/i.test(query), false, `Forbidden GLOBAL fallback SQL: ${query}`);
    assert.equal(/ON DUPLICATE KEY UPDATE/i.test(query), false, `Unsafe ON DUPLICATE KEY UPDATE SQL: ${query}`);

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
      assert.equal(query.includes('project_key = ?'), true, `Lot SELECT must scope by project_key: ${query}`);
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
        (r) =>
          r.project_key === scope &&
          (r.id.toLowerCase() === q1 || r.lot_code.toLowerCase() === q2),
      );
      return { rows: found ? [{ id: found.id }] : [] };
    }
    if (query.startsWith('SELECT id FROM rt_linked_artifacts WHERE project_key = ?')) {
      const scope = String(params[0]);
      const q1 = String(params[1]).toLowerCase();
      const q2 = String(params[2]).toLowerCase();
      const found = Array.from(this.artifacts.values()).find(
        (r) =>
          r.project_key === scope &&
          (r.id.toLowerCase() === q1 || r.external_key.toLowerCase() === q2),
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
      const byProject = new Map<string, ArtRec[]>();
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
    if (query.startsWith('SELECT id, project_key FROM rt_linked_artifacts')) {
      const keyLower = String(params[0]).toLowerCase();
      const rows = Array.from(this.artifacts.values())
        .filter((r) => r.kind === 'JIRA_ISSUE' && r.external_key.toLowerCase() === keyLower)
        .sort((a, b) => a.project_key.localeCompare(b.project_key) || a.id.localeCompare(b.id))
        .slice(0, 25)
        .map((r) => ({ id: r.id, project_key: r.project_key }));
      return { rows };
    }
    if (query.startsWith('SELECT project_key, lot_code, part_number FROM rt_component_lots WHERE id = ?')) {
      const row = this.lots.get(String(params[0]));
      return { rows: row ? [{ project_key: row.project_key, lot_code: row.lot_code, part_number: row.part_number }] : [] };
    }
    if (query.startsWith('SELECT project_key FROM ')) {
      const pk = String(params[0]);
      if (query.includes('FROM rt_suppliers WHERE id = ?')) {
        const row = this.suppliers.get(pk);
        return { rows: row ? [{ project_key: row.project_key }] : [] };
      }
      if (query.includes('FROM rt_component_lots WHERE id = ?')) {
        const row = this.lots.get(pk);
        return { rows: row ? [{ project_key: row.project_key }] : [] };
      }
      if (query.includes('FROM rt_assemblies WHERE id = ?')) {
        const row = this.assemblies.get(pk);
        return { rows: row ? [{ project_key: row.project_key }] : [] };
      }
      if (query.includes('FROM rt_linked_artifacts WHERE id = ?')) {
        const row = this.artifacts.get(pk);
        return { rows: row ? [{ project_key: row.project_key }] : [] };
      }
      if (query.includes('FROM rt_lot_edges WHERE edge_key = ?')) {
        const row = this.edges.get(pk);
        return { rows: row ? [{ project_key: row.project_key }] : [] };
      }
    }
    if (query.startsWith('UPDATE ')) {
      this.onBeforeUpdate?.(query, params);
      const override = this.onUpdateOverride?.(query, params);
      if (override !== undefined) {
        return override;
      }
    }
    if (query.startsWith('UPDATE rt_component_lots SET status = ? WHERE id = ? AND project_key = ?')) {
      const [status, id, scope] = params;
      const row = this.lots.get(String(id));
      if (row && row.project_key === String(scope)) {
        row.status = status as LotRec['status'];
        return this.updateResponse(1);
      }
      return this.updateResponse(0);
    }
    if (query.startsWith('INSERT INTO rt_audit_events')) {
      const [id, lot_id, actor_account_id, action_type, detail, created_at, project_key] = params.map(String);
      this.audits.unshift({ id, lot_id, actor_account_id, action_type, detail, created_at, project_key });
      return { rows: [] };
    }
    if (query.startsWith('SELECT id, lot_id, actor_account_id, action_type')) {
      const scope = String(params[0]);
      return { rows: this.audits.filter((a) => a.project_key === scope) };
    }
    if (query.startsWith('SELECT COUNT(*) AS cnt FROM rt_audit_events')) {
      const scope = String(params[0]);
      return { rows: [{ cnt: this.audits.filter((a) => a.project_key === scope).length }] };
    }
    if (query.startsWith('INSERT INTO rt_suppliers')) {
      const [id, name, tier, region, risk_rating, backup_supplier_id, max_weekly_capacity_units, project_key] = params;
      const key = String(id);
      if (this.suppliers.has(key)) throw this.duplicateKeyError(key);
      this.suppliers.set(key, {
        id: key,
        name: String(name),
        tier: tier as SupRec['tier'],
        region: String(region),
        risk_rating: Number(risk_rating),
        backup_supplier_id: backup_supplier_id ? String(backup_supplier_id) : null,
        max_weekly_capacity_units: max_weekly_capacity_units !== null ? Number(max_weekly_capacity_units) : null,
        project_key: String(project_key),
      });
      return { rows: [] };
    }
    if (query.startsWith('UPDATE rt_suppliers SET')) {
      const [name, tier, region, risk_rating, backup_supplier_id, max_weekly_capacity_units, id, scope] = params;
      const row = this.suppliers.get(String(id));
      if (row && row.project_key === String(scope)) {
        row.name = String(name);
        row.tier = tier as SupRec['tier'];
        row.region = String(region);
        row.risk_rating = Number(risk_rating);
        row.backup_supplier_id = backup_supplier_id ? String(backup_supplier_id) : null;
        row.max_weekly_capacity_units = max_weekly_capacity_units !== null ? Number(max_weekly_capacity_units) : null;
        return this.updateResponse(1);
      }
      return this.updateResponse(0);
    }
    if (query.startsWith('INSERT INTO rt_component_lots')) {
      const [id, lot_code, part_number, part_name, supplier_id, firmware_version, status, unit_count, unit_cost_usd, project_key] = params;
      const key = String(id);
      if (this.lots.has(key)) throw this.duplicateKeyError(key);
      this.lots.set(key, {
        id: key,
        lot_code: String(lot_code),
        part_number: String(part_number),
        part_name: String(part_name),
        supplier_id: String(supplier_id),
        firmware_version: firmware_version ? String(firmware_version) : null,
        status: status as LotRec['status'],
        unit_count: Number(unit_count),
        unit_cost_usd: Number(unit_cost_usd),
        project_key: String(project_key),
      });
      return { rows: [] };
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
        row.status = status as LotRec['status'];
        row.unit_count = Number(unit_count);
        row.unit_cost_usd = Number(unit_cost_usd);
        return this.updateResponse(1);
      }
      return this.updateResponse(0);
    }
    if (query.startsWith('INSERT INTO rt_assemblies')) {
      const [id, name, product_line, regulated_standard, sla_penalty_per_day_usd, project_key] = params;
      const key = String(id);
      if (this.assemblies.has(key)) throw this.duplicateKeyError(key);
      this.assemblies.set(key, {
        id: key,
        name: String(name),
        product_line: String(product_line),
        regulated_standard: regulated_standard as AsmRec['regulated_standard'],
        sla_penalty_per_day_usd: Number(sla_penalty_per_day_usd),
        project_key: String(project_key),
      });
      return { rows: [] };
    }
    if (query.startsWith('UPDATE rt_assemblies SET')) {
      const [name, product_line, regulated_standard, sla_penalty_per_day_usd, id, scope] = params;
      const row = this.assemblies.get(String(id));
      if (row && row.project_key === String(scope)) {
        row.name = String(name);
        row.product_line = String(product_line);
        row.regulated_standard = regulated_standard as AsmRec['regulated_standard'];
        row.sla_penalty_per_day_usd = Number(sla_penalty_per_day_usd);
        return this.updateResponse(1);
      }
      return this.updateResponse(0);
    }
    if (query.startsWith('INSERT INTO rt_linked_artifacts')) {
      const [id, kind, external_key, title, owner_account_id, owner_name, status, url, project_key] = params;
      const key = String(id);
      if (this.artifacts.has(key)) throw this.duplicateKeyError(key);
      this.artifacts.set(key, {
        id: key,
        kind: kind as ArtRec['kind'],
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
        row.kind = kind as ArtRec['kind'];
        row.external_key = String(external_key);
        row.title = String(title);
        row.owner_account_id = owner_account_id ? String(owner_account_id) : null;
        row.owner_name = owner_name ? String(owner_name) : null;
        row.status = status ? String(status) : null;
        row.url = url ? String(url) : null;
        return this.updateResponse(1);
      }
      return this.updateResponse(0);
    }
    if (query.startsWith('INSERT INTO rt_lot_edges')) {
      const [edge_key, source_id, target_id, relation, project_key] = params.map(String);
      if (this.edges.has(edge_key)) throw this.duplicateKeyError(edge_key);
      this.edges.set(edge_key, {
        edge_key,
        source_id,
        target_id,
        relation: relation as EdgeRec['relation'],
        project_key,
      });
      return { rows: [] };
    }
    if (query.startsWith('UPDATE rt_lot_edges SET')) {
      const [source_id, target_id, relation, edge_key, scope] = params.map(String);
      const row = this.edges.get(edge_key);
      if (row && row.project_key === scope) {
        row.source_id = source_id;
        row.target_id = target_id;
        row.relation = relation as EdgeRec['relation'];
        return this.updateResponse(1);
      }
      return this.updateResponse(0);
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
      if (this.identities.has(key)) throw this.duplicateKeyError(key);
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
      return existing && existing.project_key === scope ? this.updateResponse(1) : this.updateResponse(0);
    }
    if (
      query.includes('FROM rt_advisories') ||
      query.includes('FROM rt_package_findings') ||
      query.includes('FROM rt_finding_observations')
    ) {
      return { rows: [] };
    }
    throw new Error(`Unexpected SQL in test: ${query}`);
  }
}

function setupMocks() {
  const db = new MemoryForgeSql();
  const createdIssues: Array<{ projectKey: string; summary: string }> = [];
  let issueSeq = 100;

  mock.method(sql, 'prepare', (stmt: string) => db.prepare(stmt));
  mock.method(kvs, 'get', async () => null);
  mock.method(kvs, 'set', async () => undefined);
  mock.method(api, 'asUser', () => ({
    requestJira: async (routeObj: { value?: string } | string, init?: { method?: string; body?: string }) => {
      const path = typeof routeObj === 'string' ? routeObj : String(routeObj?.value ?? '');
      if (path.includes('/rest/api/3/mypermissions')) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            permissions: {
              EDIT_ISSUES: { havePermission: true },
              BROWSE_PROJECTS: { havePermission: true },
            },
          }),
        };
      }
      if (path.includes('/rest/api/3/issue/createmeta')) {
        return { ok: true, status: 200, json: async () => ({ issueTypes: [{ name: 'Task', subtask: false }] }) };
      }
      if (path.startsWith('/rest/api/3/issue/') && (!init?.method || init.method === 'GET')) {
        const key = path.slice('/rest/api/3/issue/'.length).split('?')[0].toUpperCase();
        const prefix = key.split('-')[0] || 'GLOBAL';
        return {
          ok: true,
          status: 200,
          json: async () => ({
            key,
            fields: {
              summary: `Issue ${key}`,
              status: { name: 'IN_PROGRESS' },
              project: { key: prefix },
            },
          }),
        };
      }
      if (path === '/rest/api/3/issue' && init?.method === 'POST') {
        const parsed = JSON.parse(init.body ?? '{}') as { fields?: { project?: { key?: string }; summary?: string } };
        const proj = parsed.fields?.project?.key ?? 'PROJ';
        issueSeq += 1;
        const key = `${proj}-${issueSeq}`;
        createdIssues.push({ projectKey: proj, summary: parsed.fields?.summary ?? '' });
        return { ok: true, status: 201, json: async () => ({ id: String(issueSeq), key }) };
      }
      if (path.includes('/wiki/api/v2/spaces')) {
        return { ok: true, status: 200, json: async () => ({ results: [{ id: 'sp-1', key: 'ENG', name: 'Engineering' }] }) };
      }
      if (path === '/wiki/api/v2/pages' && init?.method === 'POST') {
        return { ok: true, status: 200, json: async () => ({ id: 'pg-900', title: '8D Report', _links: { webui: '/spaces/ENG/pages/900' } }) };
      }
      return { ok: true, status: 200, json: async () => ({}) };
    },
    requestConfluence: async (routeObj: { value?: string } | string, init?: { method?: string }) => {
      const path = typeof routeObj === 'string' ? routeObj : String(routeObj?.value ?? '');
      if (path.includes('/wiki/api/v2/spaces')) {
        return { ok: true, status: 200, json: async () => ({ results: [{ id: 'sp-1', key: 'ENG', name: 'Engineering' }] }) };
      }
      if (path === '/wiki/api/v2/pages' && init?.method === 'POST') {
        return { ok: true, status: 200, json: async () => ({ id: 'pg-900', title: '8D Report', _links: { webui: '/spaces/ENG/pages/900' } }) };
      }
      return { ok: false, status: 404, json: async () => ({}) };
    },
  }));

  return { db, createdIssues };
}

test('Wave 1: Project A cannot update Project B lot via repository, resolver, or Rovo action', async (t) => {
  const { db } = setupMocks();
  t.after(() => mock.restoreAll());

  await upsertSupplier(
    { id: 'projb-sup-1', name: 'Registry B', tier: 'TIER_1', region: 'us-east-1', riskRating: 80 },
    'PROJB',
  );
  await upsertLot(
    {
      id: 'projb-lot-402',
      lotCode: 'REL-B-402',
      partNumber: '@b/pkg',
      partName: 'Package B',
      supplierId: 'projb-sup-1',
      status: 'QUARANTINED',
      unitCount: 100,
      unitCostUsd: 50,
    },
    'PROJB',
  );

  // Direct repository call scoped to PROJA must fail closed
  const directRes = await updateLotStatus('projb-lot-402', 'CLEARED', 'user-a', 'Attempted bypass', 'PROJA');
  assert.equal(directRes, null);
  assert.equal(db.lots.get('projb-lot-402')?.status, 'QUARANTINED');
  assert.equal(db.audits.length, 0);

  // UI Resolver call inside PROJA targeting PROJB's lot ID must reject
  await assert.rejects(
    () =>
      uiResolverHandler(
        {
          call: {
            functionKey: 'updateLotStatusAction',
            payload: { lotId: 'projb-lot-402', status: 'CLEARED', reason: 'Cross-project attempt' },
          },
          context: { extension: { project: { key: 'PROJA' } } },
        },
        { principal: { accountId: 'user-a' } },
      ),
    /not found/i,
  );
  assert.equal(db.lots.get('projb-lot-402')?.status, 'QUARANTINED');

  // Rovo action scoped to PROJA targeting PROJB's lot ID must fail
  const rovoRes = await setLotQuarantineAction({
    input: { lotId: 'projb-lot-402', status: 'CLEARED', reason: 'Rovo bypass' },
    context: { principal: { accountId: 'user-a' }, extension: { projectKey: 'PROJA' } },
  });
  assert.equal(rovoRes.success, false);
  assert.equal(db.lots.get('projb-lot-402')?.status, 'QUARANTINED');
});

test('Wave 1: GLOBAL records cannot leak into project-scoped queries while standalone GLOBAL works', async (t) => {
  const { db } = setupMocks();
  t.after(() => mock.restoreAll());

  await upsertSupplier(
    { id: 'sup-global', name: 'Global Registry', tier: 'TIER_1', region: 'us-east-1', riskRating: 75 },
    undefined,
  );
  await upsertLot(
    {
      id: 'lot-402',
      lotCode: 'REL-GLOBAL-1',
      partNumber: '@global/core',
      partName: 'Global SDK',
      supplierId: 'sup-global',
      status: 'QUARANTINED',
      unitCount: 300,
      unitCostUsd: 100,
    },
    undefined,
  );
  await upsertAssembly(
    {
      id: 'asm-global',
      name: 'Global API',
      productLine: 'Platform',
      regulatedStandard: 'PCI_DSS_4_0',
      slaPenaltyPerDayUsd: 10000,
      lotIds: ['lot-402'],
    },
    undefined,
  );
  await upsertEdge({ sourceId: 'lot-402', targetId: 'asm-global', relation: 'INSTALLED_IN' }, undefined);
  await updateLotStatus('lot-402', 'AT_RISK', 'admin-global', 'Standalone flag', undefined);

  // Scoped project PROJA with 0 rows must NOT fall back to GLOBAL
  const projADataset = await loadGraphDataset('default-root', 'PROJA');
  assert.equal(projADataset.suppliers.length, 0);
  assert.equal(projADataset.lots.length, 0);
  assert.equal(projADataset.assemblies.length, 0);
  assert.equal(await resolveNodeIdByQuery('REL-GLOBAL-1', 'PROJA'), null);
  const projAAudits = await listAuditEventsPage(25, 0, 'PROJA');
  assert.equal(projAAudits.events.length, 0);
  assert.equal(projAAudits.totalCount, 0);

  // Standalone GLOBAL mode remains intact
  const globalDataset = await loadGraphDataset('lot-402', undefined);
  assert.equal(globalDataset.suppliers.length, 1);
  assert.equal(globalDataset.lots.length, 1);
  assert.equal(globalDataset.lots[0].status, 'AT_RISK');
  assert.equal(globalDataset.assemblies.length, 1);
  assert.equal(await resolveNodeIdByQuery('REL-GLOBAL-1', undefined), 'lot-402');
  const globalAudits = await listAuditEventsPage(25, 0, undefined);
  assert.equal(globalAudits.totalCount, 1);
  assert.equal(db.lots.get('lot-402')?.project_key, 'GLOBAL');
});

test('Wave 1: Identically named suppliers and assemblies coexist in separate projects without hijacking', async (t) => {
  const { db } = setupMocks();
  t.after(() => mock.restoreAll());

  const resA = await createCustomLotAndLineage({
    actorAccountId: 'user-a',
    projectKey: 'PROJA',
    lotCode: 'REL-A-101',
    partNumber: '@a/sdk',
    partName: 'SDK A',
    status: 'QUARANTINED',
    unitCount: 50,
    unitCostUsd: 20,
    newSupplierName: 'Docker Hub Shared Name',
    newSupplierRegion: 'us-east-1',
    newAssemblyName: 'Shared Service Name',
    newAssemblyStandard: 'PCI_DSS_4_0',
    newAssemblySlaPerDay: 5000,
    autoCreateCapa: false,
  });

  const resB = await createCustomLotAndLineage({
    actorAccountId: 'user-b',
    projectKey: 'PROJB',
    lotCode: 'REL-B-101',
    partNumber: '@b/sdk',
    partName: 'SDK B',
    status: 'CLEARED',
    unitCount: 80,
    unitCostUsd: 30,
    newSupplierName: 'Docker Hub Shared Name',
    newSupplierRegion: 'eu-west-1',
    newAssemblyName: 'Shared Service Name',
    newAssemblyStandard: 'SOC2_TYPE_II',
    newAssemblySlaPerDay: 8000,
    autoCreateCapa: false,
  });

  const dsA = await loadGraphDataset(resA.lot.id, 'PROJA');
  const dsB = await loadGraphDataset(resB.lot.id, 'PROJB');

  assert.equal(dsA.suppliers.length, 1);
  assert.equal(dsA.assemblies.length, 1);
  assert.equal(dsB.suppliers.length, 1);
  assert.equal(dsB.assemblies.length, 1);
  assert.notEqual(dsA.suppliers[0].id, dsB.suppliers[0].id);
  assert.notEqual(dsA.assemblies[0].id, dsB.assemblies[0].id);
  assert.equal(db.assemblies.get(dsA.assemblies[0].id)?.project_key, 'PROJA');
  assert.equal(db.assemblies.get(dsB.assemblies[0].id)?.project_key, 'PROJB');
});

test('Wave 1: Project-scoped resolvers resolve default lot dynamically instead of hardcoded lot-402', async (t) => {
  const { createdIssues } = setupMocks();
  t.after(() => mock.restoreAll());

  await upsertSupplier(
    { id: 'kan-sup-1', name: 'npm KAN', tier: 'TIER_1', region: 'us-east-1', riskRating: 70, backupSupplierId: 'kan-sup-2' },
    'KAN',
  );
  await upsertSupplier(
    { id: 'kan-sup-2', name: 'Mirror KAN', tier: 'TIER_1', region: 'eu-central-1', riskRating: 15, maxWeeklyCapacityUnits: 1000 },
    'KAN',
  );
  await upsertLot(
    {
      id: 'kan-lot-402',
      lotCode: 'REL-KAN-402',
      partNumber: '@kan/jwt',
      partName: 'KAN Verifier',
      supplierId: 'kan-sup-1',
      status: 'QUARANTINED',
      unitCount: 200,
      unitCostUsd: 100,
    },
    'KAN',
  );

  // Omitted lotId/rootId resolves kan-lot-402 automatically
  const sim = (await uiResolverHandler(
    {
      call: { functionKey: 'runSimulation', payload: { scenario: 'REROUTE_BACKUP' } },
      context: { extension: { project: { key: 'KAN' } } },
    },
    { principal: { accountId: 'user-kan' } },
  )) as { targetLotId: string };
  assert.equal(sim.targetLotId, 'kan-lot-402');

  const dossier = (await uiResolverHandler(
    {
      call: { functionKey: 'publishDossierAction', payload: {} },
      context: { extension: { project: { key: 'KAN' } } },
    },
    { principal: { accountId: 'user-kan' } },
  )) as { published: boolean };
  assert.equal(dossier.published, true);

  const eightD = await spawnEightDActionPlan({
    actorAccountId: 'user-kan',
    projectKey: 'KAN',
  });
  assert.equal(eightD.lotCode, 'REL-KAN-402');
  assert.equal(eightD.createdKeys.length, 3);
  assert.equal(createdIssues[0].projectKey, 'KAN');

  // Explicitly passing non-existent unscoped lot-402 in KAN still fails closed
  await assert.rejects(
    () =>
      uiResolverHandler(
        {
          call: { functionKey: 'runSimulation', payload: { rootId: 'lot-402', targetLotId: 'lot-402' } },
          context: { extension: { project: { key: 'KAN' } } },
        },
        { principal: { accountId: 'user-kan' } },
      ),
    /not found/i,
  );
});

test('Wave 1: Moved Jira issues still enforce quarantine blocks via authoritative project or linked artifact', async (t) => {
  setupMocks();
  t.after(() => mock.restoreAll());

  // Scenario A: Issue OLD-1 now lives in project NEW (fields.project.key = NEW), summary mentions NEW's held release
  await upsertSupplier(
    { id: 'new-sup-1', name: 'New Registry', tier: 'TIER_1', region: 'us-east-1', riskRating: 80 },
    'NEW',
  );
  await upsertLot(
    {
      id: 'new-lot-1',
      lotCode: 'REL-NEW-901',
      partNumber: '@new/auth',
      partName: 'Auth Core',
      supplierId: 'new-sup-1',
      status: 'QUARANTINED',
      unitCount: 150,
      unitCostUsd: 90,
    },
    'NEW',
  );

  const movedSummaryVerdict = await validateReleaseGateTransition({
    issue: {
      key: 'OLD-1',
      fields: {
        summary: 'Release readiness check for REL-NEW-901',
        project: { key: 'NEW' },
      },
    },
  });
  assert.equal(movedSummaryVerdict.result, false);
  assert.match(movedSummaryVerdict.errorMessage ?? '', /REL-NEW-901/);

  // Scenario B: Issue LEG-77 linked in project LEGACY, event arrives from DEST (no LEG-77 link in DEST)
  await upsertSupplier(
    { id: 'legacy-sup-1', name: 'Legacy Registry', tier: 'TIER_1', region: 'us-east-1', riskRating: 85 },
    'LEGACY',
  );
  await upsertLot(
    {
      id: 'legacy-lot-1',
      lotCode: 'REL-LEG-77',
      partNumber: '@leg/tls',
      partName: 'Legacy TLS',
      supplierId: 'legacy-sup-1',
      status: 'QUARANTINED',
      unitCount: 90,
      unitCostUsd: 110,
    },
    'LEGACY',
  );
  await upsertArtifact(
    {
      id: 'art-jira-leg-77',
      kind: 'JIRA_ISSUE',
      externalKey: 'LEG-77',
      title: 'TLS Hold',
      status: 'IN_PROGRESS',
      url: '/browse/LEG-77',
    },
    'LEGACY',
  );
  await upsertEdge({ sourceId: 'legacy-lot-1', targetId: 'art-jira-leg-77', relation: 'TRACKED_IN_JIRA' }, 'LEGACY');

  // Wave 1.3: Must fail closed without adopting LEGACY or leaking REL-LEG-77 to DEST
  const movedLinkedVerdict = await validateReleaseGateTransition({
    issue: {
      key: 'LEG-77',
      fields: {
        summary: 'Close deployment ticket',
        project: { key: 'DEST' },
      },
    },
  });
  assert.equal(movedLinkedVerdict.result, false);
  assert.equal((movedLinkedVerdict.errorMessage ?? '').includes('REL-LEG-77'), false);
  assert.equal((movedLinkedVerdict.errorMessage ?? '').includes('LEGACY'), false);

  const rovoClearance = await checkLotClearanceAction({
    input: { issueKey: 'LEG-77' },
    context: { extension: { projectKey: 'DEST' } },
  });
  assert.equal(rovoClearance.success, false);
  assert.equal(rovoClearance.message.includes('REL-LEG-77'), false);
  assert.equal(rovoClearance.message.includes('LEGACY'), false);

  // Even when LEGACY lot is CLEARED, DEST cannot rely on cross-project adoption without immutable Jira issue ID
  await updateLotStatus('legacy-lot-1', 'CLEARED', 'lead-legacy', 'Mitigated', 'LEGACY');
  const clearedCrossProjectVerdict = await validateReleaseGateTransition({
    issue: {
      key: 'LEG-77',
      fields: {
        summary: 'Close deployment ticket',
        project: { key: 'DEST' },
      },
    },
  });
  assert.equal(clearedCrossProjectVerdict.result, false);

  // Same-project validation inside LEGACY still clears cleanly once lot is CLEARED
  const inScopeLegacyVerdict = await validateReleaseGateTransition({
    issue: {
      key: 'LEG-77',
      fields: {
        summary: 'Close deployment ticket',
        project: { key: 'LEGACY' },
      },
    },
  });
  assert.equal(inScopeLegacyVerdict.result, true);
});

test('Wave 1.1: Cross-project same-ID upserts fail closed across all 5 tables with zero mutation', async (t) => {
  const { db } = setupMocks();
  t.after(() => mock.restoreAll());

  await upsertSupplier(
    {
      id: 'shared-sup-id',
      name: 'Original Registry',
      tier: 'TIER_1',
      region: 'us-east-1',
      riskRating: 40,
      backupSupplierId: 'sup-b',
      maxWeeklyCapacityUnits: 900,
    },
    'PROJA',
  );
  await upsertLot(
    {
      id: 'shared-lot-id',
      lotCode: 'REL-ORIG-1',
      partNumber: '@orig/core',
      partName: 'Original SDK',
      supplierId: 'shared-sup-id',
      firmwareVersion: 'v1.0.0',
      status: 'QUARANTINED',
      unitCount: 250,
      unitCostUsd: 75,
    },
    'PROJA',
  );
  await upsertAssembly(
    {
      id: 'shared-asm-id',
      name: 'Original Service',
      productLine: 'Core',
      regulatedStandard: 'PCI_DSS_4_0',
      slaPenaltyPerDayUsd: 18000,
      lotIds: ['shared-lot-id'],
    },
    'PROJA',
  );
  await upsertArtifact(
    {
      id: 'shared-art-id',
      kind: 'JIRA_ISSUE',
      externalKey: 'ORIG-10',
      title: 'Original Gate',
      ownerAccountId: 'owner-a',
      ownerName: 'Alice',
      status: 'IN_PROGRESS',
      url: '/browse/ORIG-10',
    },
    'PROJA',
  );
  const sharedEdgeKey = 'shared:edge:key';
  await upsertEdge(
    { sourceId: 'shared-lot-id', targetId: 'shared-asm-id', relation: 'INSTALLED_IN' },
    'PROJA',
    sharedEdgeKey,
  );

  const origSup = structuredClone(db.suppliers.get('shared-sup-id'));
  const origLot = structuredClone(db.lots.get('shared-lot-id'));
  const origAsm = structuredClone(db.assemblies.get('shared-asm-id'));
  const origArt = structuredClone(db.artifacts.get('shared-art-id'));
  const origEdge = structuredClone(db.edges.get(sharedEdgeKey));

  await assert.rejects(
    () =>
      upsertSupplier(
        {
          id: 'shared-sup-id',
          name: 'Tampered Registry',
          tier: 'TIER_2',
          region: 'eu-west-1',
          riskRating: 99,
          maxWeeklyCapacityUnits: 1,
        },
        'PROJB',
      ),
    (err: unknown) => err instanceof ValidationError && /Cross-project ID conflict/i.test(err.message),
  );
  await assert.rejects(
    () =>
      upsertLot(
        {
          id: 'shared-lot-id',
          lotCode: 'REL-HACKED',
          partNumber: '@hack/pkg',
          partName: 'Tampered',
          supplierId: 'other-sup',
          status: 'CLEARED',
          unitCount: 1,
          unitCostUsd: 1,
        },
        'PROJB',
      ),
    (err: unknown) => err instanceof ValidationError && /Cross-project ID conflict/i.test(err.message),
  );
  await assert.rejects(
    () =>
      upsertAssembly(
        {
          id: 'shared-asm-id',
          name: 'Tampered Service',
          productLine: 'Evil',
          regulatedStandard: 'ISO_27001',
          slaPenaltyPerDayUsd: 1,
          lotIds: [],
        },
        'PROJB',
      ),
    (err: unknown) => err instanceof ValidationError && /Cross-project ID conflict/i.test(err.message),
  );
  await assert.rejects(
    () =>
      upsertArtifact(
        {
          id: 'shared-art-id',
          kind: 'CONFLUENCE_SOP',
          externalKey: 'EVIL-99',
          title: 'Tampered Title',
          status: 'APPROVED',
          url: '/wiki/evil',
        },
        'PROJB',
      ),
    (err: unknown) => err instanceof ValidationError && /Cross-project ID conflict/i.test(err.message),
  );
  await assert.rejects(
    () =>
      upsertEdge(
        { sourceId: 'evil-src', targetId: 'evil-dst', relation: 'BLOCKS_GOAL' },
        'PROJB',
        sharedEdgeKey,
      ),
    (err: unknown) => err instanceof ValidationError && /Cross-project ID conflict/i.test(err.message),
  );

  // Also ensure GLOBAL cannot overwrite PROJA rows
  await assert.rejects(
    () =>
      upsertLot(
        {
          id: 'shared-lot-id',
          lotCode: 'REL-GLOBAL-OVERWRITE',
          partNumber: '@g/pkg',
          partName: 'Global Override',
          supplierId: 'shared-sup-id',
          status: 'CLEARED',
          unitCount: 5,
          unitCostUsd: 5,
        },
        undefined,
      ),
    /Cross-project ID conflict/i,
  );

  assert.deepEqual(db.suppliers.get('shared-sup-id'), origSup);
  assert.deepEqual(db.lots.get('shared-lot-id'), origLot);
  assert.deepEqual(db.assemblies.get('shared-asm-id'), origAsm);
  assert.deepEqual(db.artifacts.get('shared-art-id'), origArt);
  assert.deepEqual(db.edges.get(sharedEdgeKey), origEdge);
});

test('Wave 1.1: Same-project upserts, concurrent ID contention, and GLOBAL upserts behave safely', async (t) => {
  const { db } = setupMocks();
  t.after(() => mock.restoreAll());

  // Concurrent race on a brand-new ID: one project inserts, the other rejects without mutating
  const raceResults = await Promise.allSettled([
    upsertLot(
      {
        id: 'race-lot-1',
        lotCode: 'REL-RACE-A',
        partNumber: '@race/a',
        partName: 'Race A',
        supplierId: 'sup-a',
        status: 'QUARANTINED',
        unitCount: 100,
        unitCostUsd: 50,
      },
      'PROJA',
    ),
    upsertLot(
      {
        id: 'race-lot-1',
        lotCode: 'REL-RACE-B',
        partNumber: '@race/b',
        partName: 'Race B',
        supplierId: 'sup-b',
        status: 'CLEARED',
        unitCount: 999,
        unitCostUsd: 999,
      },
      'PROJB',
    ),
  ]);
  assert.equal(raceResults[0].status, 'fulfilled');
  assert.equal(raceResults[1].status, 'rejected');
  assert.equal(db.lots.get('race-lot-1')?.project_key, 'PROJA');
  assert.equal(db.lots.get('race-lot-1')?.lot_code, 'REL-RACE-A');

  // Valid same-project updates mutate fields and preserve ownership
  await upsertLot(
    {
      id: 'race-lot-1',
      lotCode: 'REL-RACE-A',
      partNumber: '@race/a',
      partName: 'Race A Updated',
      supplierId: 'sup-a',
      status: 'CLEARED',
      unitCount: 120,
      unitCostUsd: 55,
    },
    'PROJA',
  );
  assert.equal(db.lots.get('race-lot-1')?.part_name, 'Race A Updated');
  assert.equal(db.lots.get('race-lot-1')?.status, 'CLEARED');
  assert.equal(db.lots.get('race-lot-1')?.project_key, 'PROJA');

  // Standalone GLOBAL create + same-scope update work cleanly
  await upsertSupplier(
    { id: 'global-sup-1', name: 'Global Sup', tier: 'TIER_1', region: 'us-east-1', riskRating: 50 },
    undefined,
  );
  await upsertSupplier(
    { id: 'global-sup-1', name: 'Global Sup v2', tier: 'TIER_1', region: 'eu-central-1', riskRating: 30 },
    undefined,
  );
  assert.equal(db.suppliers.get('global-sup-1')?.name, 'Global Sup v2');
  assert.equal(db.suppliers.get('global-sup-1')?.project_key, 'GLOBAL');
});

test('Wave 1.1: Ambiguous Jira artifact matches fail deterministically and changed keys never bind blindly', async (t) => {
  const { db } = setupMocks();
  t.after(() => mock.restoreAll());

  // Duplicate externalKey DUP-50 exists across BOTH ALPHA and BETA (with conflicting lot states)
  await upsertSupplier({ id: 'alpha-sup', name: 'Alpha Reg', tier: 'TIER_1', region: 'us', riskRating: 80 }, 'ALPHA');
  await upsertLot(
    {
      id: 'alpha-lot',
      lotCode: 'REL-ALPHA',
      partNumber: '@alpha/pkg',
      partName: 'Alpha Pkg',
      supplierId: 'alpha-sup',
      status: 'QUARANTINED',
      unitCount: 50,
      unitCostUsd: 100,
    },
    'ALPHA',
  );
  await upsertArtifact(
    { id: 'alpha-art-dup50', kind: 'JIRA_ISSUE', externalKey: 'DUP-50', title: 'Alpha Dup', url: '/browse/DUP-50' },
    'ALPHA',
  );
  await upsertEdge({ sourceId: 'alpha-lot', targetId: 'alpha-art-dup50', relation: 'TRACKED_IN_JIRA' }, 'ALPHA');

  await upsertSupplier({ id: 'beta-sup', name: 'Beta Reg', tier: 'TIER_1', region: 'us', riskRating: 20 }, 'BETA');
  await upsertLot(
    {
      id: 'beta-lot',
      lotCode: 'REL-BETA',
      partNumber: '@beta/pkg',
      partName: 'Beta Pkg',
      supplierId: 'beta-sup',
      status: 'CLEARED',
      unitCount: 50,
      unitCostUsd: 100,
    },
    'BETA',
  );
  await upsertArtifact(
    { id: 'beta-art-dup50', kind: 'JIRA_ISSUE', externalKey: 'DUP-50', title: 'Beta Dup', url: '/browse/DUP-50' },
    'BETA',
  );
  await upsertEdge({ sourceId: 'beta-lot', targetId: 'beta-art-dup50', relation: 'TRACKED_IN_JIRA' }, 'BETA');

  // Unmatched preferred project ('GAMMA') must return AMBIGUOUS cleanly instead of picking rows[0]
  const ambiguousLookup = await findLinkedArtifactScopeByIssueKey('DUP-50', 'GAMMA');
  assert.deepEqual(ambiguousLookup, { status: 'AMBIGUOUS', projectKeys: ['ALPHA', 'BETA'] });

  const ambiguousVerdict = await validateReleaseGateTransition({
    issue: { key: 'DUP-50', fields: { summary: 'Transition attempt', project: { key: 'GAMMA' } } },
  });
  assert.equal(ambiguousVerdict.result, false);
  assert.match(ambiguousVerdict.errorMessage ?? '', /ambiguous/i);
  for (const forbidden of ['ALPHA', 'BETA', 'alpha-art-dup50', 'beta-art-dup50', 'REL-ALPHA', 'REL-BETA']) {
    assert.equal((ambiguousVerdict.errorMessage ?? '').includes(forbidden), false);
  }
  assert.equal(db.audits.length, 0);

  const ambiguousRovo = await checkLotClearanceAction({
    input: { issueKey: 'DUP-50' },
    context: { extension: { projectKey: 'GAMMA' } },
  });
  assert.equal(ambiguousRovo.success, false);
  assert.match(ambiguousRovo.message, /Ambiguous Jira issue links/i);
  for (const forbidden of ['ALPHA', 'BETA', 'alpha-art-dup50', 'beta-art-dup50', 'REL-ALPHA', 'REL-BETA']) {
    assert.equal(ambiguousRovo.message.includes(forbidden), false);
  }

  // When event originates in BETA itself, deterministic preferred-project match uses BETA (CLEARED -> allowed)
  const betaVerdict = await validateReleaseGateTransition({
    issue: { key: 'DUP-50', fields: { summary: 'Transition inside BETA', project: { key: 'BETA' } } },
  });
  assert.equal(betaVerdict.result, true);

  // Changed issue key (OLD-1 stored in ALPHA as QUARANTINED; moved issue arrives renamed as NEW-42 with generic summary)
  await upsertArtifact(
    { id: 'alpha-art-old1', kind: 'JIRA_ISSUE', externalKey: 'OLD-1', title: 'Old Hold', url: '/browse/OLD-1' },
    'ALPHA',
  );
  await upsertEdge({ sourceId: 'alpha-lot', targetId: 'alpha-art-old1', relation: 'TRACKED_IN_JIRA' }, 'ALPHA');

  const changedKeyNoMention = await validateReleaseGateTransition({
    issue: { key: 'NEW-42', fields: { summary: 'Routine release check', project: { key: 'GAMMA' } } },
  });
  assert.equal(changedKeyNoMention.result, true);
  assert.deepEqual(await findLinkedArtifactScopeByIssueKey('NEW-42', 'GAMMA'), { status: 'NOT_FOUND' });
});

test('Wave 1.2: Intra-project duplicates, >25 matches, and preferred-project uniqueness fail closed properly', async (t) => {
  const { db } = setupMocks();
  t.after(() => mock.restoreAll());

  // 1. Multiple matching Jira artifacts WITHIN preferred project (PROJA) -> must return AMBIGUOUS (never pick lowest ID)
  await upsertSupplier({ id: 'pa-sup', name: 'PA Reg', tier: 'TIER_1', region: 'us-east-1', riskRating: 50 }, 'PROJA');
  await upsertLot(
    {
      id: 'pa-lot-clear',
      lotCode: 'REL-PA-CLEAR',
      partNumber: '@pa/clear',
      partName: 'PA Clear',
      supplierId: 'pa-sup',
      status: 'CLEARED',
      unitCount: 100,
      unitCostUsd: 20,
    },
    'PROJA',
  );
  await upsertLot(
    {
      id: 'pa-lot-hold',
      lotCode: 'REL-PA-HOLD',
      partNumber: '@pa/hold',
      partName: 'PA Hold',
      supplierId: 'pa-sup',
      status: 'QUARANTINED',
      unitCount: 100,
      unitCostUsd: 20,
    },
    'PROJA',
  );
  await upsertArtifact(
    { id: 'pa-art-1', kind: 'JIRA_ISSUE', externalKey: 'PROJA-10', title: 'Clear link', url: '/browse/PROJA-10' },
    'PROJA',
  );
  await upsertArtifact(
    { id: 'pa-art-2', kind: 'JIRA_ISSUE', externalKey: 'PROJA-10', title: 'Hold link', url: '/browse/PROJA-10' },
    'PROJA',
  );
  await upsertEdge({ sourceId: 'pa-lot-clear', targetId: 'pa-art-1', relation: 'TRACKED_IN_JIRA' }, 'PROJA');
  await upsertEdge({ sourceId: 'pa-lot-hold', targetId: 'pa-art-2', relation: 'TRACKED_IN_JIRA' }, 'PROJA');

  assert.deepEqual(await findLinkedArtifactScopeByIssueKey('PROJA-10', 'PROJA'), {
    status: 'AMBIGUOUS',
    projectKeys: ['PROJA'],
  });

  const intraGateVerdict = await validateReleaseGateTransition({
    issue: { key: 'PROJA-10', fields: { summary: 'Deploy PROJA', project: { key: 'PROJA' } } },
  });
  assert.equal(intraGateVerdict.result, false);
  assert.match(intraGateVerdict.errorMessage ?? '', /ambiguous/i);
  assert.equal(db.audits.length, 0);

  const intraRovoVerdict = await checkLotClearanceAction({
    input: { issueKey: 'PROJA-10' },
    context: { extension: { projectKey: 'PROJA' } },
  });
  assert.equal(intraRovoVerdict.success, false);
  assert.match(intraRovoVerdict.message, /Ambiguous Jira issue links/i);

  // 2. Duplicate across projects: XPROJ has 2 matches, YPROJ has strictly 1 -> YPROJ preferred resolves UNIQUE, XPROJ returns AMBIGUOUS
  await upsertSupplier({ id: 'x-sup', name: 'X Reg', tier: 'TIER_1', region: 'us', riskRating: 40 }, 'XPROJ');
  await upsertLot(
    {
      id: 'x-lot',
      lotCode: 'REL-X-1',
      partNumber: '@x/pkg',
      partName: 'X Pkg',
      supplierId: 'x-sup',
      status: 'CLEARED',
      unitCount: 50,
      unitCostUsd: 10,
    },
    'XPROJ',
  );
  await upsertArtifact({ id: 'x-art-1', kind: 'JIRA_ISSUE', externalKey: 'CROSS-20', title: 'X1' }, 'XPROJ');
  await upsertArtifact({ id: 'x-art-2', kind: 'JIRA_ISSUE', externalKey: 'CROSS-20', title: 'X2' }, 'XPROJ');

  await upsertSupplier({ id: 'y-sup', name: 'Y Reg', tier: 'TIER_1', region: 'us', riskRating: 90 }, 'YPROJ');
  await upsertLot(
    {
      id: 'y-lot',
      lotCode: 'REL-Y-1',
      partNumber: '@y/pkg',
      partName: 'Y Pkg',
      supplierId: 'y-sup',
      status: 'QUARANTINED',
      unitCount: 50,
      unitCostUsd: 10,
    },
    'YPROJ',
  );
  await upsertArtifact({ id: 'y-art-1', kind: 'JIRA_ISSUE', externalKey: 'CROSS-20', title: 'Y1' }, 'YPROJ');
  await upsertEdge({ sourceId: 'y-lot', targetId: 'y-art-1', relation: 'TRACKED_IN_JIRA' }, 'YPROJ');

  assert.deepEqual(await findLinkedArtifactScopeByIssueKey('CROSS-20', 'YPROJ'), {
    status: 'UNIQUE',
    artifactId: 'y-art-1',
    projectKey: 'YPROJ',
  });
  assert.deepEqual(await findLinkedArtifactScopeByIssueKey('CROSS-20', 'XPROJ'), {
    status: 'AMBIGUOUS',
    projectKeys: ['XPROJ'],
  });

  const preferredYGate = await validateReleaseGateTransition({
    issue: { key: 'CROSS-20', fields: { summary: 'Release Y', project: { key: 'YPROJ' } } },
  });
  assert.equal(preferredYGate.result, false);
  assert.match(preferredYGate.errorMessage ?? '', /REL-Y-1/);

  // 3. More than 25 matching artifacts: LIMIT 25 cannot hide ZZZ after 27 AAA rows, nor >25 single-project duplicates
  for (let i = 1; i <= 27; i += 1) {
    await upsertArtifact(
      { id: `aaa-bulk-${String(i).padStart(2, '0')}`, kind: 'JIRA_ISSUE', externalKey: 'BULK-99', title: `Dup ${i}` },
      'AAA',
    );
  }
  await upsertArtifact(
    { id: 'zzz-bulk-01', kind: 'JIRA_ISSUE', externalKey: 'BULK-99', title: 'ZZZ Solo' },
    'ZZZ',
  );

  assert.deepEqual(await findLinkedArtifactScopeByIssueKey('BULK-99', 'GAMMA'), {
    status: 'AMBIGUOUS',
    projectKeys: ['AAA', 'ZZZ'],
  });
  assert.deepEqual(await findLinkedArtifactScopeByIssueKey('BULK-99', 'ZZZ'), {
    status: 'UNIQUE',
    artifactId: 'zzz-bulk-01',
    projectKey: 'ZZZ',
  });

  const bulkGate = await validateReleaseGateTransition({
    issue: { key: 'BULK-99', fields: { summary: 'Bulk check', project: { key: 'GAMMA' } } },
  });
  assert.equal(bulkGate.result, false);
  assert.match(bulkGate.errorMessage ?? '', /ambiguous/i);

  const bulkRovo = await checkLotClearanceAction({
    input: { issueKey: 'BULK-99' },
    context: { extension: { projectKey: 'GAMMA' } },
  });
  assert.equal(bulkRovo.success, false);
  assert.match(bulkRovo.message, /Ambiguous Jira issue links/i);

  // >25 duplicates in a single project must also be AMBIGUOUS (not UNIQUE)
  for (let i = 1; i <= 27; i += 1) {
    await upsertArtifact(
      { id: `solo-dup-${String(i).padStart(2, '0')}`, kind: 'JIRA_ISSUE', externalKey: 'SOLO-88', title: `Solo ${i}` },
      'SOLO',
    );
  }
  assert.deepEqual(await findLinkedArtifactScopeByIssueKey('SOLO-88', 'SOLO'), {
    status: 'AMBIGUOUS',
    projectKeys: ['SOLO'],
  });
  assert.deepEqual(await findLinkedArtifactScopeByIssueKey('SOLO-88', undefined), {
    status: 'AMBIGUOUS',
    projectKeys: ['SOLO'],
  });
});

test('Wave 1.2: Same-project updates work for all 5 types and zero-row conditional updates fail closed', async (t) => {
  const { db } = setupMocks();
  t.after(() => mock.restoreAll());

  // 1. Seed all 5 types in UPDPROJ and perform same-project updates on each
  await upsertSupplier(
    { id: 'upd-sup', name: 'Sup v1', tier: 'TIER_1', region: 'us-east-1', riskRating: 50, maxWeeklyCapacityUnits: 200 },
    'UPDPROJ',
  );
  await upsertSupplier(
    { id: 'upd-sup', name: 'Sup v2', tier: 'TIER_2', region: 'eu-west-1', riskRating: 25, maxWeeklyCapacityUnits: 800 },
    'UPDPROJ',
  );
  assert.equal(db.suppliers.get('upd-sup')?.name, 'Sup v2');
  assert.equal(db.suppliers.get('upd-sup')?.tier, 'TIER_2');
  assert.equal(db.suppliers.get('upd-sup')?.project_key, 'UPDPROJ');

  await upsertLot(
    {
      id: 'upd-lot',
      lotCode: 'REL-UPD-1',
      partNumber: '@upd/core',
      partName: 'Core v1',
      supplierId: 'upd-sup',
      status: 'QUARANTINED',
      unitCount: 100,
      unitCostUsd: 40,
    },
    'UPDPROJ',
  );
  await upsertLot(
    {
      id: 'upd-lot',
      lotCode: 'REL-UPD-1',
      partNumber: '@upd/core',
      partName: 'Core v2',
      supplierId: 'upd-sup',
      status: 'CLEARED',
      unitCount: 150,
      unitCostUsd: 45,
    },
    'UPDPROJ',
  );
  assert.equal(db.lots.get('upd-lot')?.part_name, 'Core v2');
  assert.equal(db.lots.get('upd-lot')?.status, 'CLEARED');

  await upsertAssembly(
    {
      id: 'upd-asm',
      name: 'Service v1',
      productLine: 'Core',
      regulatedStandard: 'PCI_DSS_4_0',
      slaPenaltyPerDayUsd: 5000,
      lotIds: ['upd-lot'],
    },
    'UPDPROJ',
  );
  await upsertAssembly(
    {
      id: 'upd-asm',
      name: 'Service v2',
      productLine: 'Payments',
      regulatedStandard: 'SOC2_TYPE_II',
      slaPenaltyPerDayUsd: 9000,
      lotIds: ['upd-lot'],
    },
    'UPDPROJ',
  );
  assert.equal(db.assemblies.get('upd-asm')?.name, 'Service v2');
  assert.equal(db.assemblies.get('upd-asm')?.regulated_standard, 'SOC2_TYPE_II');

  await upsertArtifact(
    { id: 'upd-art', kind: 'JIRA_ISSUE', externalKey: 'UPD-1', title: 'Gate v1', status: 'OPEN', url: '/browse/UPD-1' },
    'UPDPROJ',
  );
  await upsertArtifact(
    { id: 'upd-art', kind: 'JIRA_ISSUE', externalKey: 'UPD-1', title: 'Gate v2', status: 'DONE', url: '/browse/UPD-1' },
    'UPDPROJ',
  );
  assert.equal(db.artifacts.get('upd-art')?.title, 'Gate v2');
  assert.equal(db.artifacts.get('upd-art')?.status, 'DONE');

  await upsertEdge({ sourceId: 'upd-lot', targetId: 'upd-asm', relation: 'INSTALLED_IN' }, 'UPDPROJ', 'upd:edge:1');
  await upsertEdge({ sourceId: 'upd-lot', targetId: 'upd-art', relation: 'TRACKED_IN_JIRA' }, 'UPDPROJ', 'upd:edge:1');
  assert.equal(db.edges.get('upd:edge:1')?.relation, 'TRACKED_IN_JIRA');
  assert.equal(db.edges.get('upd:edge:1')?.target_id, 'upd-art');

  // 2. Concurrent deletion between SELECT project_key and conditional UPDATE -> affectedRows = 0 -> must reject cleanly for ALL 5 types
  db.onBeforeUpdate = (query) => {
    if (query.startsWith('UPDATE rt_suppliers SET')) {
      db.suppliers.delete('upd-sup');
    } else if (query.startsWith('UPDATE rt_component_lots SET lot_code = ?')) {
      db.lots.delete('upd-lot');
    } else if (query.startsWith('UPDATE rt_assemblies SET')) {
      db.assemblies.delete('upd-asm');
    } else if (query.startsWith('UPDATE rt_linked_artifacts SET')) {
      db.artifacts.delete('upd-art');
    } else if (query.startsWith('UPDATE rt_lot_edges SET')) {
      db.edges.delete('upd:edge:1');
    }
  };

  await assert.rejects(
    () =>
      upsertSupplier(
        { id: 'upd-sup', name: 'Sup v3', tier: 'TIER_1', region: 'us-east-1', riskRating: 10 },
        'UPDPROJ',
      ),
    (err: unknown) => err instanceof ValidationError && /Scoped upsert failed/i.test(err.message),
  );
  await assert.rejects(
    () =>
      upsertLot(
        {
          id: 'upd-lot',
          lotCode: 'REL-UPD-1',
          partNumber: '@upd/core',
          partName: 'Core v3',
          supplierId: 'upd-sup',
          status: 'QUARANTINED',
          unitCount: 150,
          unitCostUsd: 45,
        },
        'UPDPROJ',
      ),
    (err: unknown) => err instanceof ValidationError && /Scoped upsert failed/i.test(err.message),
  );
  await assert.rejects(
    () =>
      upsertAssembly(
        {
          id: 'upd-asm',
          name: 'Service v3',
          productLine: 'Core',
          regulatedStandard: 'PCI_DSS_4_0',
          slaPenaltyPerDayUsd: 9000,
          lotIds: ['upd-lot'],
        },
        'UPDPROJ',
      ),
    (err: unknown) => err instanceof ValidationError && /Scoped upsert failed/i.test(err.message),
  );
  await assert.rejects(
    () =>
      upsertArtifact(
        { id: 'upd-art', kind: 'JIRA_ISSUE', externalKey: 'UPD-1', title: 'Gate v3', status: 'DONE', url: '/browse/UPD-1' },
        'UPDPROJ',
      ),
    (err: unknown) => err instanceof ValidationError && /Scoped upsert failed/i.test(err.message),
  );
  await assert.rejects(
    () =>
      upsertEdge({ sourceId: 'upd-lot', targetId: 'upd-asm', relation: 'INSTALLED_IN' }, 'UPDPROJ', 'upd:edge:1'),
    (err: unknown) => err instanceof ValidationError && /Scoped upsert failed/i.test(err.message),
  );

  // updateLotStatus concurrent delete before conditional UPDATE returns null and writes zero audit rows
  await upsertLot(
    {
      id: 'upd-lot-status',
      lotCode: 'REL-UPD-2',
      partNumber: '@upd/status',
      partName: 'Status Lot',
      supplierId: 'upd-sup',
      status: 'QUARANTINED',
      unitCount: 25,
      unitCostUsd: 10,
    },
    'UPDPROJ',
  );
  const auditsBefore = db.audits.length;
  db.onBeforeUpdate = (query) => {
    if (query.startsWith('UPDATE rt_component_lots SET status = ?')) {
      db.lots.delete('upd-lot-status');
    }
  };
  const statusRes = await updateLotStatus('upd-lot-status', 'AT_RISK', 'user-upd', 'Concurrent delete test', 'UPDPROJ');
  assert.equal(statusRes, null);
  assert.equal(db.audits.length, auditsBefore);
});

test('Wave 1.3: Cross-project Jira externalKey single match never adopts foreign project and requires known context', async (t) => {
  setupMocks();
  t.after(() => mock.restoreAll());

  await upsertSupplier({ id: 'src-sup', name: 'Source Reg', tier: 'TIER_1', region: 'us', riskRating: 80 }, 'SRC');
  await upsertLot(
    {
      id: 'src-lot',
      lotCode: 'REL-SRC-1',
      partNumber: '@src/pkg',
      partName: 'Src Pkg',
      supplierId: 'src-sup',
      status: 'QUARANTINED',
      unitCount: 10,
      unitCostUsd: 50,
    },
    'SRC',
  );
  await upsertArtifact(
    { id: 'src-art-1', kind: 'JIRA_ISSUE', externalKey: 'SRC-101', title: 'Src Issue', url: '/browse/SRC-101' },
    'SRC',
  );
  await upsertEdge({ sourceId: 'src-lot', targetId: 'src-art-1', relation: 'TRACKED_IN_JIRA' }, 'SRC');

  // 1. Current project known ('SRC'): local match resolves cleanly and local resolveNodeIdByQuery works
  assert.deepEqual(await findLinkedArtifactScopeByIssueKey('SRC-101', 'SRC'), {
    status: 'UNIQUE',
    artifactId: 'src-art-1',
    projectKey: 'SRC',
  });
  assert.equal(await resolveNodeIdByQuery('SRC-101', 'SRC'), 'src-art-1');

  // 2. Different current project ('OTHER') with 0 local matches: must NEVER adopt 'SRC'
  assert.deepEqual(await findLinkedArtifactScopeByIssueKey('SRC-101', 'OTHER'), {
    status: 'CROSS_PROJECT_UNVERIFIED',
    projectKeys: ['SRC'],
  });
  assert.equal(await resolveNodeIdByQuery('SRC-101', 'OTHER'), null);

  // 3. Unknown current project (undefined): single DB externalKey match still refuses to guess project
  assert.deepEqual(await findLinkedArtifactScopeByIssueKey('SRC-101', undefined), {
    status: 'CROSS_PROJECT_UNVERIFIED',
    projectKeys: ['SRC'],
  });

  // 4. Both workflow validator and Rovo clearance apply identical fail-closed rules without leaking foreign project/lot data
  const otherGate = await validateReleaseGateTransition({
    issue: { key: 'SRC-101', fields: { summary: 'Check', project: { key: 'OTHER' } } },
  });
  assert.equal(otherGate.result, false);
  assert.match(otherGate.errorMessage ?? '', /immutable Jira issue ID mapping/i);
  assert.equal((otherGate.errorMessage ?? '').includes('REL-SRC-1'), false);

  // Missing explicit project with matching issue-key prefix (SRC-101) resolves cleanly within SRC
  const missingProjGate = await validateReleaseGateTransition({
    issue: { key: 'SRC-101', fields: { summary: 'Check' } },
  });
  assert.equal(missingProjGate.result, false);
  assert.match(missingProjGate.errorMessage ?? '', /REL-SRC-1/);

  const missingProjRovo = await checkLotClearanceAction({
    input: { issueKey: 'SRC-101' },
    context: {},
  });
  assert.equal(missingProjRovo.success, true);
  assert.equal((missingProjRovo.data as { cleared?: boolean }).cleared, false);

  // GLOBAL-prefixed issue without authoritative project fails closed without adopting foreign/GLOBAL artifact
  const globalPrefixGate = await validateReleaseGateTransition({
    issue: { key: 'GLOBAL-101', fields: { summary: 'Check' } },
  });
  assert.equal(globalPrefixGate.result, true);

  // Keep explicit foreign-project Rovo rejection check
  const otherRovo = await checkLotClearanceAction({
    input: { issueKey: 'SRC-101' },
    context: { extension: { projectKey: 'OTHER' } },
  });
  assert.equal(otherRovo.success, false);
  assert.match(otherRovo.message, /immutable Jira issue ID mapping/i);
  assert.equal(otherRovo.message.includes('REL-SRC-1'), false);

  // 5. Same-project SRC checks remain functional
  const validSrcRovo = await checkLotClearanceAction({
    input: { issueKey: 'SRC-101' },
    context: { extension: { projectKey: 'SRC' } },
  });
  assert.equal(validSrcRovo.success, true);
  assert.equal((validSrcRovo.data as { cleared?: boolean }).cleared, false);
});

test('Wave 1.3: Forge SQL update response semantics handle changed, identical, matched-info, zero-row, and malformed results', async (t) => {
  const { db } = setupMocks();
  t.after(() => mock.restoreAll());

  // Direct verification of didConditionalUpdateMatchRow across all 5 metadata shapes
  assert.equal(
    didConditionalUpdateMatchRow({
      affectedRows: 1,
      fieldCount: 0,
      info: 'Rows matched: 1  Changed: 1  Warnings: 0',
      insertId: 0,
      serverStatus: 2,
      warningStatus: 0,
    }),
    true,
  );
  assert.equal(
    didConditionalUpdateMatchRow({
      affectedRows: 1,
      fieldCount: 0,
      info: 'Rows matched: 1  Changed: 0  Warnings: 0',
      insertId: 0,
      serverStatus: 2,
      warningStatus: 0,
    }),
    true,
  );
  assert.equal(
    didConditionalUpdateMatchRow({
      affectedRows: 0,
      fieldCount: 0,
      info: 'Rows matched: 1, Changed: 0',
      insertId: 0,
      serverStatus: 2,
      warningStatus: 0,
    }),
    true,
  );
  assert.equal(
    didConditionalUpdateMatchRow({
      affectedRows: 0,
      fieldCount: 0,
      info: 'Rows matched: 0  Changed: 0  Warnings: 0',
      insertId: 0,
      serverStatus: 2,
      warningStatus: 0,
    }),
    false,
  );
  for (const malformed of [undefined, null, [], {}, { info: 'unexpected format' }, { affectedRows: Number.NaN }]) {
    assert.equal(didConditionalUpdateMatchRow(malformed), false);
  }

  // End-to-end verification through upsertLot()
  await upsertLot(
    {
      id: 'meta-lot-1',
      lotCode: 'REL-META-1',
      partNumber: '@meta/pkg',
      partName: 'Meta v1',
      supplierId: 'meta-sup',
      status: 'AT_RISK',
      unitCount: 10,
      unitCostUsd: 25,
    },
    'METAPROJ',
  );

  // 1. One matched row with changed values
  db.onUpdateOverride = () => ({
    rows: { affectedRows: 1, fieldCount: 0, info: 'Rows matched: 1  Changed: 1  Warnings: 0', insertId: 0, serverStatus: 2, warningStatus: 0 },
  });
  await upsertLot(
    {
      id: 'meta-lot-1',
      lotCode: 'REL-META-1',
      partNumber: '@meta/pkg',
      partName: 'Meta v2',
      supplierId: 'meta-sup',
      status: 'AT_RISK',
      unitCount: 10,
      unitCostUsd: 25,
    },
    'METAPROJ',
  );

  // 2. One matched row with identical values (TiDB CLIENT_FOUND_ROWS: affectedRows = 1)
  db.onUpdateOverride = () => ({
    rows: { affectedRows: 1, fieldCount: 0, info: 'Rows matched: 1  Changed: 0  Warnings: 0', insertId: 0, serverStatus: 2, warningStatus: 0 },
  });
  await upsertLot(
    {
      id: 'meta-lot-1',
      lotCode: 'REL-META-1',
      partNumber: '@meta/pkg',
      partName: 'Meta v2',
      supplierId: 'meta-sup',
      status: 'AT_RISK',
      unitCount: 10,
      unitCostUsd: 25,
    },
    'METAPROJ',
  );

  // 3. Same-value update where driver reports affectedRows = 0 with info 'Rows matched: 1, Changed: 0'
  db.onUpdateOverride = () => ({
    rows: { affectedRows: 0, fieldCount: 0, info: 'Rows matched: 1, Changed: 0', insertId: 0, serverStatus: 2, warningStatus: 0 },
  });
  await upsertLot(
    {
      id: 'meta-lot-1',
      lotCode: 'REL-META-1',
      partNumber: '@meta/pkg',
      partName: 'Meta v2',
      supplierId: 'meta-sup',
      status: 'AT_RISK',
      unitCount: 10,
      unitCostUsd: 25,
    },
    'METAPROJ',
  );

  // 4. Zero matched rows -> fail closed
  db.onUpdateOverride = () => ({
    rows: { affectedRows: 0, fieldCount: 0, info: 'Rows matched: 0  Changed: 0  Warnings: 0', insertId: 0, serverStatus: 2, warningStatus: 0 },
  });
  await assert.rejects(
    () =>
      upsertLot(
        {
          id: 'meta-lot-1',
          lotCode: 'REL-META-1',
          partNumber: '@meta/pkg',
          partName: 'Meta v3',
          supplierId: 'meta-sup',
          status: 'CLEARED',
          unitCount: 10,
          unitCostUsd: 25,
        },
        'METAPROJ',
      ),
    (err: unknown) => err instanceof ValidationError && /Scoped upsert failed/i.test(err.message),
  );

  // 5. Missing or unrecognized update metadata -> fail closed
  for (const badRows of [undefined, [], {}, { info: 'Rows touched: 1' }]) {
    db.onUpdateOverride = () => ({ rows: badRows });
    await assert.rejects(
      () =>
        upsertLot(
          {
            id: 'meta-lot-1',
            lotCode: 'REL-META-1',
            partNumber: '@meta/pkg',
            partName: 'Meta v3',
            supplierId: 'meta-sup',
            status: 'CLEARED',
            unitCount: 10,
            unitCostUsd: 25,
          },
          'METAPROJ',
        ),
      (err: unknown) => err instanceof ValidationError && /Scoped upsert failed/i.test(err.message),
    );
  }
});

test('Wave 1.4: Non-disclosing ambiguity errors, safe project-scope fallback, and contradictory SQL update metadata handling', async (t) => {
  const { db } = setupMocks();
  t.after(() => mock.restoreAll());

  // 1. Cross-project & unverified ambiguity errors must NEVER leak foreign project keys
  await upsertArtifact(
    { id: 'sec-art-1', kind: 'JIRA_ISSUE', externalKey: 'SEC-90', title: 'Sec Dup 1' },
    'SECRETPROJ',
  );
  await upsertArtifact(
    { id: 'sec-art-2', kind: 'JIRA_ISSUE', externalKey: 'SEC-90', title: 'Sec Dup 2' },
    'SECRETPROJ',
  );
  const callerGate = await validateReleaseGateTransition({
    issue: { key: 'SEC-90', fields: { summary: 'Check', project: { key: 'CALLER' } } },
  });
  assert.equal(callerGate.result, false);
  assert.match(callerGate.errorMessage ?? '', /ambiguous/i);
  assert.equal((callerGate.errorMessage ?? '').includes('SECRETPROJ'), false);

  const callerRovo = await checkLotClearanceAction({
    input: { issueKey: 'SEC-90' },
    context: { extension: { projectKey: 'CALLER' } },
  });
  assert.equal(callerRovo.success, false);
  assert.match(callerRovo.message, /Ambiguous Jira issue links/i);
  assert.equal(callerRovo.message.includes('SECRETPROJ'), false);

  // Intra-project ambiguity inside SECRETPROJ itself may reference its own active scope
  const ownRovo = await checkLotClearanceAction({
    input: { issueKey: 'SEC-90' },
    context: { extension: { projectKey: 'SECRETPROJ' } },
  });
  assert.equal(ownRovo.success, false);
  assert.match(ownRovo.message, /active project SECRETPROJ/i);

  // 2. Invalid / GLOBAL explicit project keys never bypass Jira prefix fallback or adopt standalone GLOBAL links
  await upsertSupplier({ id: 'sup-glob', name: 'Global Sup', tier: 'TIER_1', region: 'us', riskRating: 50 }, 'GLOBAL');
  await upsertLot(
    {
      id: 'glob-lot',
      lotCode: 'REL-GLOB-50',
      partNumber: '@glob/pkg',
      partName: 'Glob Pkg',
      supplierId: 'sup-glob',
      status: 'QUARANTINED',
      unitCount: 25,
      unitCostUsd: 10,
    },
    'GLOBAL',
  );
  await upsertArtifact(
    { id: 'glob-art-50', kind: 'JIRA_ISSUE', externalKey: 'REAL-50', title: 'Glob Art' },
    'GLOBAL',
  );
  await upsertEdge({ sourceId: 'glob-lot', targetId: 'glob-art-50', relation: 'TRACKED_IN_JIRA' }, 'GLOBAL');

  // Calling findLinkedArtifactScopeByIssueKey with '!@#' or 'GLOBAL' must NOT adopt GLOBAL as an authoritative Jira scope
  assert.equal((await findLinkedArtifactScopeByIssueKey('REAL-50', 'GLOBAL')).status, 'CROSS_PROJECT_UNVERIFIED');
  assert.equal((await findLinkedArtifactScopeByIssueKey('REAL-50', '!@#')).status, 'CROSS_PROJECT_UNVERIFIED');

  // Malformed explicit project context ('!@#') must fail closed rather than falling back or adopting GLOBAL
  await upsertSupplier({ id: 'sup-real', name: 'Real Sup', tier: 'TIER_1', region: 'us', riskRating: 80 }, 'REAL');
  await upsertLot(
    {
      id: 'real-lot-77',
      lotCode: 'REL-REAL-77',
      partNumber: '@real/pkg',
      partName: 'Real Pkg',
      supplierId: 'sup-real',
      status: 'QUARANTINED',
      unitCount: 15,
      unitCostUsd: 20,
    },
    'REAL',
  );
  const invalidProjGate = await validateReleaseGateTransition({
    issue: { key: 'REAL-77', fields: { summary: 'Deploy REL-REAL-77', project: { key: '!@#' } } },
  });
  assert.equal(invalidProjGate.result, false);
  assert.match(invalidProjGate.errorMessage ?? '', /invalid or non-Jira project context/i);
  assert.equal((invalidProjGate.errorMessage ?? '').includes('REL-GLOB-50'), false);

  // 3. SQL update-result parsing & contradictory metadata must fail closed
  assert.equal(didConditionalUpdateMatchRow({ info: 'Rows matched: 2  Changed: 0' }), true);
  assert.equal(didConditionalUpdateMatchRow({ affectedRows: 1, info: '' }), true);
  assert.equal(didConditionalUpdateMatchRow({ affectedRows: 2, info: 'Rows matched: 0  Changed: 0  Warnings: 0' }), false);

  const contradictoryShapes = [
    { affectedRows: 1, info: 'Rows matched: 0  Changed: 0  Warnings: 0' },
    { affectedRows: 2, info: 'Rows matched: 0  Changed: 0  Warnings: 0' },
    { affectedRows: 2, info: 'Rows matched: 1  Changed: 0  Warnings: 0' },
    { affectedRows: 0, info: 'Rows matched: 1  Changed: 1  Warnings: 0' },
    { affectedRows: 1, info: 'Rows matched: 1  Changed: 2  Warnings: 0' },
    { affectedRows: -1, info: 'Rows matched: 1  Changed: 1' },
    { affectedRows: 1.5, info: 'Rows matched: 1  Changed: 1' },
    { affectedRows: 1, info: 123 },
  ];
  for (const shape of contradictoryShapes) {
    assert.equal(didConditionalUpdateMatchRow(shape), false);
    db.onUpdateOverride = () => ({ rows: shape });
    await assert.rejects(
      () =>
        upsertLot(
          {
            id: 'real-lot-77',
            lotCode: 'REL-REAL-77',
            partNumber: '@real/pkg',
            partName: 'Real Pkg v2',
            supplierId: 'sup-real',
            status: 'CLEARED',
            unitCount: 15,
            unitCostUsd: 20,
          },
          'REAL',
        ),
      (err: unknown) => err instanceof ValidationError && /Scoped upsert failed/i.test(err.message),
    );
  }
  db.onUpdateOverride = undefined;

  // 4. Effective project scope propagation (Wave 1.4)
  await upsertSupplier({ id: 'pa123-sup', name: 'PA Sup', tier: 'TIER_1', region: 'us', riskRating: 85 }, 'PROJA');
  await upsertLot(
    {
      id: 'pa123-lot',
      lotCode: 'REL-PROJA-123',
      partNumber: '@proja/pkg',
      partName: 'ProjA Pkg',
      supplierId: 'pa123-sup',
      status: 'QUARANTINED',
      unitCount: 25,
      unitCostUsd: 40,
    },
    'PROJA',
  );
  await upsertArtifact(
    { id: 'pa123-art', kind: 'JIRA_ISSUE', externalKey: 'PROJA-123', title: 'ProjA Hold 123', url: '/browse/PROJA-123' },
    'PROJA',
  );
  await upsertEdge({ sourceId: 'pa123-lot', targetId: 'pa123-art', relation: 'TRACKED_IN_JIRA' }, 'PROJA');

  // 4a. Jira release-gate event with no fields.project.key, issue key PROJA-123, one artifact in PROJA -> resolves within PROJA
  const gateNoProj = await validateReleaseGateTransition({
    issue: { key: 'PROJA-123', fields: { summary: 'Release gate check' } },
  });
  assert.equal(gateNoProj.result, false);
  assert.match(gateNoProj.errorMessage ?? '', /REL-PROJA-123/);

  // 4b. Rovo clearance with no extension.projectKey, issue key PROJA-123, one artifact in PROJA -> resolves within PROJA
  const rovoNoProj = await checkLotClearanceAction({
    input: { issueKey: 'PROJA-123' },
    context: {},
  });
  assert.equal(rovoNoProj.success, true);
  assert.equal((rovoNoProj.data as { cleared?: boolean }).cleared, false);
  assert.match(rovoNoProj.message, /REL-PROJA-123/);

  // 4c. Issue key linked ONLY in foreign project ('FOREIGN') when queried without context ('LOCAL-888') or different context -> fails closed without disclosure
  await upsertSupplier({ id: 'frn-sup', name: 'Foreign Sup', tier: 'TIER_1', region: 'eu', riskRating: 90 }, 'FOREIGN');
  await upsertLot(
    {
      id: 'frn-lot',
      lotCode: 'REL-FOREIGN-999',
      partNumber: '@frn/pkg',
      partName: 'Foreign Pkg',
      supplierId: 'frn-sup',
      status: 'QUARANTINED',
      unitCount: 100,
      unitCostUsd: 50,
    },
    'FOREIGN',
  );
  await upsertArtifact(
    { id: 'frn-art-secret', kind: 'JIRA_ISSUE', externalKey: 'LOCAL-888', title: 'Foreign Only Link' },
    'FOREIGN',
  );
  await upsertEdge({ sourceId: 'frn-lot', targetId: 'frn-art-secret', relation: 'TRACKED_IN_JIRA' }, 'FOREIGN');

  const foreignOnlyGate = await validateReleaseGateTransition({
    issue: { key: 'LOCAL-888', fields: { summary: 'Deploy local service' } },
  });
  assert.equal(foreignOnlyGate.result, false);
  assert.match(foreignOnlyGate.errorMessage ?? '', /active project LOCAL/i);
  assert.equal((foreignOnlyGate.errorMessage ?? '').includes('FOREIGN'), false);
  assert.equal((foreignOnlyGate.errorMessage ?? '').includes('frn-art-secret'), false);
  assert.equal((foreignOnlyGate.errorMessage ?? '').includes('REL-FOREIGN-999'), false);

  const foreignOnlyRovo = await checkLotClearanceAction({
    input: { issueKey: 'LOCAL-888' },
    context: {},
  });
  assert.equal(foreignOnlyRovo.success, false);
  assert.match(foreignOnlyRovo.message, /active project LOCAL/i);
  assert.equal(foreignOnlyRovo.message.includes('FOREIGN'), false);
  assert.equal(foreignOnlyRovo.message.includes('frn-art-secret'), false);
  assert.equal(foreignOnlyRovo.message.includes('REL-FOREIGN-999'), false);

  // 4d. Explicit project context ('PROJB') conflicting with issue-key prefix ('PROJA-123'): authoritative PROJB wins and PROJA is never adopted or disclosed
  const conflictGate = await validateReleaseGateTransition({
    issue: { key: 'PROJA-123', fields: { summary: 'Release gate check', project: { key: 'PROJB' } } },
  });
  assert.equal(conflictGate.result, false);
  assert.match(conflictGate.errorMessage ?? '', /active project PROJB/i);
  assert.equal((conflictGate.errorMessage ?? '').includes('PROJA-123') && (conflictGate.errorMessage ?? '').includes('active project PROJB'), true);
  assert.equal((conflictGate.errorMessage ?? '').includes('pa123-art'), false);
  assert.equal((conflictGate.errorMessage ?? '').includes('REL-PROJA-123'), false);

  const conflictRovo = await checkLotClearanceAction({
    input: { issueKey: 'PROJA-123' },
    context: { extension: { projectKey: 'PROJB' } },
  });
  assert.equal(conflictRovo.success, false);
  assert.match(conflictRovo.message, /active project PROJB/i);
  assert.equal(conflictRovo.message.includes('pa123-art'), false);
  assert.equal(conflictRovo.message.includes('REL-PROJA-123'), false);

  // 5. Genuine cross-project AMBIGUOUS with duplicate matching artifacts across multiple projects
  await upsertSupplier({ id: 'org1-sup', name: 'Org1 Sup', tier: 'TIER_1', region: 'us', riskRating: 80 }, 'ORG1');
  await upsertLot(
    {
      id: 'org1-lot',
      lotCode: 'REL-ORG1-A',
      partNumber: '@org1/pkg',
      partName: 'Org1 Pkg',
      supplierId: 'org1-sup',
      status: 'QUARANTINED',
      unitCount: 10,
      unitCostUsd: 20,
    },
    'ORG1',
  );
  await upsertArtifact({ id: 'org1-dup-1', kind: 'JIRA_ISSUE', externalKey: 'XAMBIG-42', title: 'Org1 Dup 1' }, 'ORG1');
  await upsertArtifact({ id: 'org1-dup-2', kind: 'JIRA_ISSUE', externalKey: 'XAMBIG-42', title: 'Org1 Dup 2' }, 'ORG1');
  await upsertEdge({ sourceId: 'org1-lot', targetId: 'org1-dup-1', relation: 'TRACKED_IN_JIRA' }, 'ORG1');

  await upsertSupplier({ id: 'org2-sup', name: 'Org2 Sup', tier: 'TIER_1', region: 'eu', riskRating: 70 }, 'ORG2');
  await upsertLot(
    {
      id: 'org2-lot',
      lotCode: 'REL-ORG2-B',
      partNumber: '@org2/pkg',
      partName: 'Org2 Pkg',
      supplierId: 'org2-sup',
      status: 'CLEARED',
      unitCount: 10,
      unitCostUsd: 20,
    },
    'ORG2',
  );
  await upsertArtifact({ id: 'org2-dup-1', kind: 'JIRA_ISSUE', externalKey: 'XAMBIG-42', title: 'Org2 Dup 1' }, 'ORG2');
  await upsertArtifact({ id: 'org2-dup-2', kind: 'JIRA_ISSUE', externalKey: 'XAMBIG-42', title: 'Org2 Dup 2' }, 'ORG2');
  await upsertEdge({ sourceId: 'org2-lot', targetId: 'org2-dup-1', relation: 'TRACKED_IN_JIRA' }, 'ORG2');

  assert.deepEqual(await findLinkedArtifactScopeByIssueKey('XAMBIG-42', 'ORG3'), {
    status: 'AMBIGUOUS',
    projectKeys: ['ORG1', 'ORG2'],
  });
  const forbiddenAmbig = ['ORG1', 'ORG2', 'org1-dup-1', 'org1-dup-2', 'org2-dup-1', 'org2-dup-2', 'REL-ORG1-A', 'REL-ORG2-B'];

  const xAmbigGate = await validateReleaseGateTransition({
    issue: { key: 'XAMBIG-42', fields: { summary: 'Check', project: { key: 'ORG3' } } },
  });
  assert.equal(xAmbigGate.result, false);
  assert.match(xAmbigGate.errorMessage ?? '', /ambiguous/i);
  for (const term of forbiddenAmbig) {
    assert.equal((xAmbigGate.errorMessage ?? '').includes(term), false);
  }

  const xAmbigRovo = await checkLotClearanceAction({
    input: { issueKey: 'XAMBIG-42' },
    context: { extension: { projectKey: 'ORG3' } },
  });
  assert.equal(xAmbigRovo.success, false);
  assert.match(xAmbigRovo.message, /Ambiguous Jira issue links/i);
  for (const term of forbiddenAmbig) {
    assert.equal(xAmbigRovo.message.includes(term), false);
  }

  // 6. Project-key normalization & Jira/Rovo context handling (missing, GLOBAL, malformed, valid)
  assert.equal(normalizeProjectKey(undefined), 'GLOBAL');
  assert.equal(normalizeProjectKey(null), 'GLOBAL');
  assert.equal(normalizeProjectKey('   '), 'GLOBAL');
  assert.equal(normalizeProjectKey('GLOBAL'), 'GLOBAL');
  assert.equal(normalizeProjectKey('!@#'), 'GLOBAL');
  assert.equal(normalizeProjectKey(' sec-ops! '), 'SECOPS');
  assert.equal(normalizeProjectKey('PROJA; DROP'), 'PROJADROP');
  assert.equal(normalizeProjectKey('proja'), 'PROJA');
  assert.equal(normalizeProjectKey(' kan_1 '), 'KAN_1');

  // Valid lowercase/trimmed explicit context resolves PROJA-123 within PROJA
  const validLowerGate = await validateReleaseGateTransition({
    issue: { key: 'PROJA-123', fields: { summary: 'Check', project: { key: ' proja ' } } },
  });
  assert.equal(validLowerGate.result, false);
  assert.match(validLowerGate.errorMessage ?? '', /REL-PROJA-123/);

  const validLowerRovo = await checkLotClearanceAction({
    input: { issueKey: 'PROJA-123' },
    context: { extension: { projectKey: ' proja ' } },
  });
  assert.equal(validLowerRovo.success, true);
  assert.match(validLowerRovo.message, /REL-PROJA-123/);

  // Explicit 'GLOBAL' or malformed context values fail closed in BOTH Jira gate and Rovo clearance
  for (const badCtx of ['GLOBAL', 'global', '!@#', 'PROJA!', 'PROJA; DROP', '123', 123]) {
    const g = await validateReleaseGateTransition({
      issue: { key: 'PROJA-123', fields: { summary: 'Check', project: { key: badCtx } } },
    });
    assert.equal(g.result, false);
    assert.match(g.errorMessage ?? '', /invalid or non-Jira project context/i);
    assert.equal((g.errorMessage ?? '').includes('REL-PROJA-123'), false);

    const r = await checkLotClearanceAction({
      input: { issueKey: 'PROJA-123' },
      context: { extension: { projectKey: badCtx as unknown as string } },
    });
    assert.equal(r.success, false);
    assert.match(r.message, /Valid non-GLOBAL Jira projectKey is required|projectKey must be a string/i);
    assert.equal(r.message.includes('REL-PROJA-123'), false);
  }
});
