import test, { mock } from 'node:test';
import assert from 'node:assert/strict';
import api from '@forge/api';
import { kvs } from '@forge/kvs';
import { sql, UpdateQueryResponse } from '@forge/sql';
import { assertSafeId, ValidationError } from '../src/domain/validation';
import { onJiraIssueCreatedTrigger, validateReleaseGateTransition } from '../src/handlers/jiraGovernance';
import { checkLotClearanceAction, recommendUnloadedSmeAction } from '../src/handlers/rovoActions';
import { uiResolverHandler } from '../src/handlers/uiResolver';
import { createCustomLotAndLineage, linkJiraIssueToLot, spawnEightDActionPlan } from '../src/services/lotService';
import {
  buildScopedJiraArtifactId,
  findLinkedArtifactScopeByIssueKey,
  findProjectJiraArtifactIdByIssueKey,
  upsertArtifact,
  upsertEdge,
  upsertLot,
  upsertSupplier,
} from '../src/storage/repository';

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
  regulated_standard: string;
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

class Wave31MemorySql {
  suppliers = new Map<string, SupRow>();
  lots = new Map<string, LotRow>();
  assemblies = new Map<string, AsmRow>();
  edges = new Map<string, EdgeRow>();
  artifacts = new Map<string, ArtRow>();
  audits: AuditRow[] = [];
  queryLog: string[] = [];
  migratedNames: string[] = [];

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

  private run(query: string, params: unknown[]): { rows: unknown } {
    if (query.includes('__migrations')) {
      if (query.startsWith('SELECT ')) {
        return { rows: this.migratedNames.map((name) => ({ name })) };
      }
      if (query.startsWith('INSERT ')) {
        this.migratedNames.push(typeof params[0] === 'string' ? params[0] : `m-${this.migratedNames.length}`);
      }
      return { rows: [] };
    }

    this.queryLog.push(query);

    if (query.startsWith('SELECT id, lot_code, part_number FROM rt_component_lots WHERE project_key = ?')) {
      const scope = String(params[0]);
      return {
        rows: Array.from(this.lots.values())
          .filter((r) => r.project_key === scope)
          .map((r) => ({ id: r.id, lot_code: r.lot_code, part_number: r.part_number })),
      };
    }
    if (query.startsWith('SELECT id, name, tier, region, risk_rating')) {
      const scope = String(params[0]);
      return { rows: Array.from(this.suppliers.values()).filter((r) => r.project_key === scope) };
    }
    if (query.startsWith('SELECT id, lot_code, part_number, part_name, supplier_id')) {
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
    if (query.startsWith("SELECT id FROM rt_linked_artifacts WHERE project_key = ? AND kind = 'JIRA_ISSUE'")) {
      const scope = String(params[0]);
      const keyLower = String(params[1]).toLowerCase();
      const found = Array.from(this.artifacts.values()).find(
        (r) => r.project_key === scope && r.kind === 'JIRA_ISSUE' && r.external_key.toLowerCase() === keyLower,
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
      const scope = String(params[1]).trim().toUpperCase();
      const matches = Array.from(this.artifacts.values())
        .filter((r) => r.kind === 'JIRA_ISSUE' && r.external_key.toLowerCase() === keyLower && r.project_key.trim().toUpperCase() === scope)
        .sort((a, b) => a.id.localeCompare(b.id));
      return { rows: [{ match_count: matches.length, single_id: matches[0]?.id ?? null }] };
    }
    if (query.startsWith('SELECT UPPER(TRIM(project_key)) AS project_key, COUNT(*) AS match_count')) {
      const keyLower = String(params[0]).toLowerCase();
      const grouped = new Map<string, ArtRow[]>();
      for (const r of this.artifacts.values()) {
        if (r.kind === 'JIRA_ISSUE' && r.external_key.toLowerCase() === keyLower) {
          const p = r.project_key.trim().toUpperCase();
          const list = grouped.get(p) ?? [];
          list.push(r);
          grouped.set(p, list);
        }
      }
      return {
        rows: Array.from(grouped.entries()).map(([project_key, rows]) => ({
          project_key,
          match_count: rows.length,
          single_id: rows.sort((a, b) => a.id.localeCompare(b.id))[0]?.id ?? null,
        })),
      };
    }
    if (query.startsWith('SELECT project_key FROM ')) {
      const pk = String(params[0]);
      if (query.includes('FROM rt_suppliers')) return { rows: this.suppliers.has(pk) ? [{ project_key: this.suppliers.get(pk)!.project_key }] : [] };
      if (query.includes('FROM rt_component_lots')) return { rows: this.lots.has(pk) ? [{ project_key: this.lots.get(pk)!.project_key }] : [] };
      if (query.includes('FROM rt_assemblies')) return { rows: this.assemblies.has(pk) ? [{ project_key: this.assemblies.get(pk)!.project_key }] : [] };
      if (query.includes('FROM rt_linked_artifacts')) return { rows: this.artifacts.has(pk) ? [{ project_key: this.artifacts.get(pk)!.project_key }] : [] };
      if (query.includes('FROM rt_lot_edges')) return { rows: this.edges.has(pk) ? [{ project_key: this.edges.get(pk)!.project_key }] : [] };
    }
    if (query.startsWith('SELECT id, lot_id, actor_account_id, action_type, detail, created_at FROM rt_audit_events')) {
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
      if (this.suppliers.has(key)) throw this.dupErr(key);
      this.suppliers.set(key, {
        id: key,
        name: String(name),
        tier: tier as 'TIER_1' | 'TIER_2',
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
        regulated_standard: String(regulated_standard),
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
    if (query.startsWith('UPDATE rt_linked_artifacts')) {
      const [kind, external_key, title, owner_account_id, owner_name, status, url, id, scope] = params;
      const existing = this.artifacts.get(String(id));
      if (!existing || existing.project_key !== String(scope)) return this.okUpdate(0);
      this.artifacts.set(String(id), {
        id: String(id),
        kind: kind as ArtRow['kind'],
        external_key: String(external_key),
        title: String(title),
        owner_account_id: owner_account_id ? String(owner_account_id) : null,
        owner_name: owner_name ? String(owner_name) : null,
        status: status ? String(status) : null,
        url: url ? String(url) : null,
        project_key: String(scope),
      });
      return this.okUpdate(1);
    }
    if (query.startsWith('INSERT INTO rt_lot_edges')) {
      const [edge_key, source_id, target_id, relation, project_key] = params;
      const key = String(edge_key);
      if (this.edges.has(key)) throw this.dupErr(key);
      this.edges.set(key, {
        edge_key: key,
        source_id: String(source_id),
        target_id: String(target_id),
        relation: relation as EdgeRow['relation'],
        project_key: String(project_key),
      });
      return { rows: [] };
    }
    if (query.startsWith('UPDATE rt_lot_edges')) {
      const [source_id, target_id, relation, edge_key, scope] = params;
      const existing = this.edges.get(String(edge_key));
      if (!existing || existing.project_key !== String(scope)) return this.okUpdate(0);
      this.edges.set(String(edge_key), {
        edge_key: String(edge_key),
        source_id: String(source_id),
        target_id: String(target_id),
        relation: relation as EdgeRow['relation'],
        project_key: String(scope),
      });
      return this.okUpdate(1);
    }
    if (query.startsWith('INSERT INTO rt_audit_events')) {
      const [id, lot_id, actor_account_id, action_type, detail, created_at, project_key] = params;
      this.audits.push({
        id: String(id),
        lot_id: String(lot_id),
        actor_account_id: String(actor_account_id),
        action_type: String(action_type),
        detail: String(detail),
        created_at: String(created_at),
        project_key: String(project_key),
      });
      return { rows: [] };
    }
    return { rows: [] };
  }
}

function setupWave31Mocks(opts: {
  permsByProject?: Record<string, Record<string, boolean>>;
  issues?: Record<string, { projectKey?: unknown; summary?: string; status?: string }>;
  scannedByProject?: Record<string, Array<{ key: string; fields: { summary: string; status: { name: string } } }>>;
  nextCreatedKeyByProject?: Record<string, string[]>;
} = {}) {
  const db = new Wave31MemorySql();
  const kvsStore = new Map<string, unknown>();
  const jiraCallLog: string[] = [];

  mock.method(sql, 'prepare', (stmt: string) => db.prepare(stmt));
  mock.method(sql, 'executeDDL', async () => ({ rows: [] }));
  mock.method(sql, 'executeRaw', async () => ({ rows: [] }));
  mock.method(kvs, 'get', async (k: string) => kvsStore.get(k) ?? null);
  mock.method(kvs, 'set', async (k: string, v: unknown) => {
    kvsStore.set(k, v);
  });
  mock.method(kvs, 'delete', async (k: string) => {
    kvsStore.delete(k);
  });

  mock.method(api, 'asUser', () => ({
    requestTeamworkGraph: async () => ({ ok: false, status: 404, json: async () => ({}) }),
    requestJira: async (routeObj: { value?: string } | string, init?: { method?: string; body?: string }) => {
      const path = typeof routeObj === 'string' ? routeObj : String(routeObj?.value ?? '');
      jiraCallLog.push(`${init?.method ?? 'GET'} ${path}`);

      if (path.startsWith('/rest/api/3/mypermissions')) {
        const qIndex = path.indexOf('?');
        const sp = new URLSearchParams(qIndex >= 0 ? path.slice(qIndex + 1) : '');
        const permCsv = sp.get('permissions') ?? '';
        const issueKey = sp.get('issueKey');
        let projectKey = sp.get('projectKey') ?? '';
        if (!projectKey && issueKey) {
          const found = opts.issues?.[issueKey.toUpperCase()];
          projectKey = typeof found?.projectKey === 'string' ? found.projectKey : issueKey.split('-')[0];
        }
        const projectPerms = opts.permsByProject?.[projectKey.toUpperCase()] ?? {};
        const permissions: Record<string, { havePermission: boolean }> = {};
        for (const p of permCsv.split(',').filter(Boolean)) {
          permissions[p] = { havePermission: Boolean(projectPerms[p]) };
        }
        return { ok: true, status: 200, json: async () => ({ permissions }) };
      }
      if (path.startsWith('/rest/api/3/issue/createmeta/')) {
        return { ok: true, status: 200, json: async () => ({ issueTypes: [{ name: 'Task', subtask: false }] }) };
      }
      if (path === '/rest/api/3/issue' && init?.method === 'POST') {
        const parsed = JSON.parse(init.body ?? '{}') as { fields?: { project?: { key?: string } } };
        const proj = parsed.fields?.project?.key ?? 'PROJ';
        const queue = opts.nextCreatedKeyByProject?.[proj];
        const key = queue?.shift() ?? `${proj}-500`;
        return { ok: true, status: 201, json: async () => ({ id: '9001', key }) };
      }
      if (path.startsWith('/rest/api/3/issue/')) {
        if (path.endsWith('/comment') && init?.method === 'POST') {
          return { ok: true, status: 201, json: async () => ({}) };
        }
        const issueKey = decodeURIComponent(path.replace('/rest/api/3/issue/', '').split('?')[0]).toUpperCase();
        const found = opts.issues?.[issueKey];
        if (!found) return { ok: false, status: 404, json: async () => ({}) };
        return {
          ok: true,
          status: 200,
          json: async () => ({
            key: issueKey,
            fields: {
              summary: found.summary ?? `Summary for ${issueKey}`,
              status: { name: found.status ?? 'IN_PROGRESS' },
              project: found.projectKey === undefined ? undefined : { key: found.projectKey },
            },
          }),
        };
      }
      if (path.includes('/rest/api/3/search/jql')) {
        const qIndex = path.indexOf('?');
        const sp = new URLSearchParams(qIndex >= 0 ? path.slice(qIndex + 1) : '');
        const jql = sp.get('jql') ?? '';
        const match = /project\s*=\s*"([A-Z0-9_]+)"/i.exec(jql);
        const proj = match?.[1]?.toUpperCase() ?? '';
        return { ok: true, status: 200, json: async () => ({ issues: opts.scannedByProject?.[proj] ?? [] }) };
      }
      return { ok: true, status: 200, json: async () => ({}) };
    },
  }));

  return { db, jiraCallLog };
}

test('Wave 3.1: Scoped Jira artifact IDs prevent moved-issue and cross-project collisions while preserving legacy records', async (t) => {
  const issues: Record<string, { projectKey?: unknown; summary?: string }> = {
    'KAN-10': { projectKey: 'PROJA', summary: 'Shared release hold ticket' },
    'LEG-10': { projectKey: 'LEGACY', summary: 'Legacy ticket' },
  };
  const { db } = setupWave31Mocks({
    permsByProject: {
      PROJA: { BROWSE_PROJECTS: true, EDIT_ISSUES: true, CREATE_ISSUES: true },
      PROJB: { BROWSE_PROJECTS: true, EDIT_ISSUES: true, CREATE_ISSUES: true },
      LEGACY: { BROWSE_PROJECTS: true, EDIT_ISSUES: true },
      NEWPROJ: { BROWSE_PROJECTS: true, EDIT_ISSUES: true },
    },
    issues,
  });
  t.after(() => mock.restoreAll());

  // Seed lots in PROJA, PROJB, LEGACY, and NEWPROJ
  for (const proj of ['PROJA', 'PROJB', 'LEGACY', 'NEWPROJ']) {
    await upsertSupplier({ id: `${proj.toLowerCase()}-sup`, name: 'Registry', tier: 'TIER_1', region: 'us', riskRating: 40 }, proj);
    await upsertLot(
      {
        id: `${proj.toLowerCase()}-lot-1`,
        lotCode: `REL-${proj}-1`,
        partNumber: `@pkg/${proj.toLowerCase()}`,
        partName: `${proj} SDK`,
        supplierId: `${proj.toLowerCase()}-sup`,
        status: 'QUARANTINED',
        unitCount: 100,
        unitCostUsd: 50,
      },
      proj,
    );
  }
  await upsertLot(
    {
      id: 'legacy-lot-2',
      lotCode: 'REL-LEGACY-2',
      partNumber: '@pkg/legacy-two',
      partName: 'Legacy SDK 2',
      supplierId: 'legacy-sup',
      status: 'AT_RISK',
      unitCount: 50,
      unitCostUsd: 30,
    },
    'LEGACY',
  );

  // Legacy pre-Wave-3.1 artifact (unscoped art-jira-leg-10)
  await upsertArtifact(
    { id: 'art-jira-leg-10', kind: 'JIRA_ISSUE', externalKey: 'LEG-10', title: 'Legacy hold', status: 'OPEN', url: '/browse/LEG-10' },
    'LEGACY',
  );
  await upsertEdge({ sourceId: 'legacy-lot-1', targetId: 'art-jira-leg-10', relation: 'TRACKED_IN_JIRA' }, 'LEGACY');

  // 1. Link KAN-10 in PROJA -> creates art-jira-proja-kan-10
  await linkJiraIssueToLot({ actorAccountId: 'lead-a', lotId: 'proja-lot-1', issueKey: 'KAN-10', projectKey: 'PROJA' });
  assert.equal(db.artifacts.has('art-jira-proja-kan-10'), true);
  assert.equal(db.artifacts.has('art-jira-kan-10'), false);

  // 2. Move KAN-10 in Jira to PROJB and link in PROJB -> creates art-jira-projb-kan-10 with zero collision or PROJA mutation
  issues['KAN-10'] = { projectKey: 'PROJB', summary: 'Moved to PROJB' };
  await linkJiraIssueToLot({ actorAccountId: 'lead-b', lotId: 'projb-lot-1', issueKey: 'KAN-10', projectKey: 'PROJB' });
  assert.equal(db.artifacts.has('art-jira-projb-kan-10'), true);
  assert.equal(db.artifacts.get('art-jira-proja-kan-10')?.project_key, 'PROJA');
  assert.equal(db.artifacts.get('art-jira-proja-kan-10')?.title, 'Shared release hold ticket');

  // Verify release gate in PROJB resolves PROJB's moved KAN-10 locally without crossing to PROJA
  const gateB = await validateReleaseGateTransition({
    issue: { key: 'KAN-10', fields: { summary: 'Moved to PROJB', project: { key: 'PROJB' } } },
  });
  assert.equal(gateB.result, false);
  assert.match(gateB.errorMessage ?? '', /REL-PROJB-1/);
  assert.equal((gateB.errorMessage ?? '').includes('PROJA'), false);

  // 3. Legacy compatibility: linking LEG-10 to legacy-lot-2 in LEGACY reuses art-jira-leg-10 without duplicating
  await linkJiraIssueToLot({ actorAccountId: 'lead-leg', lotId: 'legacy-lot-2', issueKey: 'LEG-10', projectKey: 'LEGACY' });
  const legacyLeg10Rows = Array.from(db.artifacts.values()).filter(
    (a) => a.project_key === 'LEGACY' && a.external_key === 'LEG-10',
  );
  assert.equal(legacyLeg10Rows.length, 1);
  assert.equal(legacyLeg10Rows[0].id, 'art-jira-leg-10');
  const legacyLookup = await findLinkedArtifactScopeByIssueKey('LEG-10', 'LEGACY');
  assert.equal(legacyLookup.status, 'UNIQUE');

  const rovoLegacyClearance = await checkLotClearanceAction({
    input: { issueKey: 'LEG-10' },
    context: { extension: { projectKey: 'LEGACY' } },
  });
  assert.equal(rovoLegacyClearance.success, true);
  assert.equal((rovoLegacyClearance.data as { cleared: boolean }).cleared, false);

  // 4. Moving legacy LEG-10 to NEWPROJ succeeds with scoped ID art-jira-newproj-leg-10 without colliding with legacy row
  issues['LEG-10'] = { projectKey: 'NEWPROJ', summary: 'Legacy issue moved to NEWPROJ' };
  await linkJiraIssueToLot({ actorAccountId: 'lead-new', lotId: 'newproj-lot-1', issueKey: 'LEG-10', projectKey: 'NEWPROJ' });
  assert.equal(db.artifacts.has('art-jira-newproj-leg-10'), true);
  assert.equal(db.artifacts.get('art-jira-leg-10')?.project_key, 'LEGACY');

  // 5. Same pattern holds across createCustomLotAndLineage and spawnEightDActionPlan
  issues['SHR-1'] = { projectKey: 'PROJA', summary: 'Custom lot link' };
  await createCustomLotAndLineage({
    actorAccountId: 'lead-a',
    projectKey: 'PROJA',
    lotCode: 'REL-CUSTOM-A',
    partNumber: '@pa/custom',
    partName: 'Custom A',
    status: 'AT_RISK',
    unitCount: 25,
    unitCostUsd: 10,
    newSupplierName: 'Reg A',
    issueKey: 'SHR-1',
  });
  assert.equal(db.artifacts.has('art-jira-proja-shr-1'), true);

  issues['SHR-1'] = { projectKey: 'PROJB', summary: 'Custom lot link moved' };
  await createCustomLotAndLineage({
    actorAccountId: 'lead-b',
    projectKey: 'PROJB',
    lotCode: 'REL-CUSTOM-B',
    partNumber: '@pb/custom',
    partName: 'Custom B',
    status: 'AT_RISK',
    unitCount: 25,
    unitCostUsd: 10,
    newSupplierName: 'Reg B',
    issueKey: 'SHR-1',
  });
  assert.equal(db.artifacts.has('art-jira-projb-shr-1'), true);

  const spawned = await spawnEightDActionPlan({
    actorAccountId: 'lead-a',
    projectKey: 'PROJA',
    lotId: 'proja-lot-1',
  });
  assert.equal(spawned.createdKeys.length, 3);
  assert.equal(db.artifacts.has('art-jira-proja-proja-500'), true);
});

test('Wave 3.1: scanProjectIssuesAction blocks unauthorized calls before SQL reads and getDashboardState rejects foreign Jira summaries safely', async (t) => {
  const { db, jiraCallLog } = setupWave31Mocks({
    permsByProject: {
      PROJA: { BROWSE_PROJECTS: true, EDIT_ISSUES: false },
      PROJB: { BROWSE_PROJECTS: false, EDIT_ISSUES: false },
    },
    issues: {
      'PROJB-99': { projectKey: 'PROJB', summary: 'Secret foreign mention of REL-PA-1' },
      'GLOB-1': { projectKey: 'GLOBAL', summary: 'Invalid GLOBAL project REL-PA-1' },
      'MISS-1': { projectKey: undefined, summary: 'Missing project key REL-PA-1' },
      'PROJA-7': { projectKey: 'PROJA', summary: 'Investigate REL-PA-1 in PROJA' },
    },
    scannedByProject: {
      PROJA: [{ key: 'PROJA-7', fields: { summary: 'Investigate REL-PA-1 in PROJA', status: { name: 'OPEN' } } }],
    },
  });
  t.after(() => mock.restoreAll());

  await upsertSupplier({ id: 'pa-sup', name: 'Reg A', tier: 'TIER_1', region: 'us', riskRating: 40 }, 'PROJA');
  await upsertLot(
    {
      id: 'pa-lot-1',
      lotCode: 'REL-PA-1',
      partNumber: '@pa/jwt',
      partName: 'PA JWT',
      supplierId: 'pa-sup',
      status: 'QUARANTINED',
      unitCount: 200,
      unitCostUsd: 50,
    },
    'PROJA',
  );

  // 1. Unauthorized/missing/cross-project/malformed scanProjectIssuesAction produces zero SQL reads
  db.queryLog.length = 0;
  jiraCallLog.length = 0;
  await assert.rejects(
    () =>
      uiResolverHandler(
        { call: { functionKey: 'scanProjectIssuesAction', payload: {} }, context: {} },
        { principal: { accountId: 'user-a' } },
      ),
    /Authoritative Jira project context is required/i,
  );
  await assert.rejects(
    () =>
      uiResolverHandler(
        { call: { functionKey: 'scanProjectIssuesAction', payload: { projectKey: 'PROJB' } }, context: { extension: { project: { key: 'PROJA' } } } },
        { principal: { accountId: 'user-a' } },
      ),
    /Cross-project request rejected/i,
  );
  await assert.rejects(
    () =>
      uiResolverHandler(
        { call: { functionKey: 'scanProjectIssuesAction', payload: { projectKey: 42 } }, context: { extension: { project: { key: 'PROJA' } } } },
        { principal: { accountId: 'user-a' } },
      ),
    /projectKey must be a string/i,
  );
  await assert.rejects(
    () =>
      uiResolverHandler(
        { call: { functionKey: 'scanProjectIssuesAction', payload: {} }, context: { extension: { project: { key: 'PROJB' } } } },
        { principal: { accountId: 'user-b' } },
      ),
    /BROWSE_PROJECTS permission is required/i,
  );
  assert.equal(db.queryLog.length, 0);

  // Authorized scan succeeds
  const scanRes = (await uiResolverHandler(
    { call: { functionKey: 'scanProjectIssuesAction', payload: {} }, context: { extension: { project: { key: 'PROJA' } } } },
    { principal: { accountId: 'user-a' } },
  )) as { projectKey: string; issues: Array<{ key: string; matchedLotCode?: string }> };
  assert.equal(scanRes.projectKey, 'PROJA');
  assert.equal(scanRes.issues[0].matchedLotCode, 'REL-PA-1');

  // 2. getDashboardState ignores foreign-project, GLOBAL, and missing-project Jira issue summaries
  for (const mismatchKey of ['PROJB-99', 'GLOB-1', 'MISS-1']) {
    const dash = (await uiResolverHandler(
      {
        call: { functionKey: 'getDashboardState', payload: {} },
        context: { extension: { project: { key: 'PROJA' }, issue: { key: mismatchKey } } },
      },
      { principal: { accountId: 'user-a' } },
    )) as { suggestedLotId?: string; suggestedLotCode?: string };
    assert.equal(dash.suggestedLotId, undefined);
    assert.equal(dash.suggestedLotCode, undefined);
  }

  // Same-project issue summary still resolves suggested lot cleanly
  const dashOk = (await uiResolverHandler(
    {
      call: { functionKey: 'getDashboardState', payload: {} },
      context: { extension: { project: { key: 'PROJA' }, issue: { key: 'PROJA-7' } } },
    },
    { principal: { accountId: 'user-a' } },
  )) as { suggestedLotId?: string; suggestedLotCode?: string };
  assert.equal(dashOk.suggestedLotId, 'pa-lot-1');
  assert.equal(dashOk.suggestedLotCode, 'REL-PA-1');
});

test('Wave 3.1: onJiraIssueCreatedTrigger skips irrelevant updates at zero SQL cost and uses bounded 1-table lot lookups', async (t) => {
  const { db } = setupWave31Mocks({
    permsByProject: { PROJA: { BROWSE_PROJECTS: true } },
  });
  t.after(() => mock.restoreAll());

  await upsertSupplier({ id: 'pa-sup', name: 'Reg A', tier: 'TIER_1', region: 'us', riskRating: 40 }, 'PROJA');
  await upsertLot(
    {
      id: 'pa-lot-1',
      lotCode: 'REL-PA-402',
      partNumber: '@pa/signer',
      partName: 'PA Signer',
      supplierId: 'pa-sup',
      status: 'QUARANTINED',
      unitCount: 100,
      unitCostUsd: 50,
    },
    'PROJA',
  );

  // 1. Non-summary update -> 0 SQL queries
  db.queryLog.length = 0;
  const statusUpdate = await onJiraIssueCreatedTrigger({
    eventType: 'avi:jira:updated:issue',
    issue: { key: 'PROJA-11', fields: { summary: 'Hold REL-PA-402 immediately', project: { key: 'PROJA' } } },
    changelog: { items: [{ field: 'status', fieldId: 'status', fromString: 'To Do', toString: 'In Progress' }] },
  });
  assert.equal(statusUpdate.linked, false);
  assert.equal(db.queryLog.length, 0);

  // No-op summary changelog -> 0 SQL queries
  const noopSummary = await onJiraIssueCreatedTrigger({
    eventType: 'avi:jira:updated:issue',
    issue: { key: 'PROJA-11', fields: { summary: 'Hold REL-PA-402 immediately', project: { key: 'PROJA' } } },
    changelog: { items: [{ field: 'summary', fromString: 'Same', toString: 'Same' }] },
  });
  assert.equal(noopSummary.linked, false);
  assert.equal(db.queryLog.length, 0);

  // Empty changelog on update -> 0 SQL queries
  const emptyChangelog = await onJiraIssueCreatedTrigger({
    eventType: 'avi:jira:updated:issue',
    issue: { key: 'PROJA-11', fields: { summary: 'Hold REL-PA-402 immediately', project: { key: 'PROJA' } } },
    changelog: { items: [] },
  });
  assert.equal(emptyChangelog.linked, false);
  assert.equal(db.queryLog.length, 0);

  // 2. Empty project without lots -> exactly 1 SQL query (does NOT load suppliers/assemblies/edges/artifacts)
  db.queryLog.length = 0;
  const emptyProj = await onJiraIssueCreatedTrigger({
    eventType: 'avi:jira:created:issue',
    issue: { key: 'PROJC-1', fields: { summary: 'Mention REL-PA-402', project: { key: 'PROJC' } } },
  });
  assert.equal(emptyProj.linked, false);
  assert.equal(db.queryLog.length, 1);

  // 3. Unmatched created issue -> exactly 1 SQL query
  db.queryLog.length = 0;
  const unmatched = await onJiraIssueCreatedTrigger({
    eventType: 'avi:jira:created:issue',
    issue: { key: 'PROJA-12', fields: { summary: 'Routine dependency bump', project: { key: 'PROJA' } } },
  });
  assert.equal(unmatched.linked, false);
  assert.equal(db.queryLog.length, 1);

  // 4. Matched summary update uses project-scoped artifact ID and lightweight queries (2 reads + 3 writes)
  db.queryLog.length = 0;
  const matchedUpdate = await onJiraIssueCreatedTrigger({
    eventType: 'avi:jira:updated:issue',
    issue: { key: 'PROJA-11', fields: { summary: 'Hold REL-PA-402 immediately', project: { key: 'PROJA' } } },
    changelog: { items: [{ field: 'summary', fromString: 'Initial ticket', toString: 'Hold REL-PA-402 immediately' }] },
    atlassianId: 'lead-a',
  });
  assert.equal(matchedUpdate.linked, true);
  assert.equal(matchedUpdate.lotCode, 'REL-PA-402');
  assert.equal(db.artifacts.has('art-jira-proja-proja-11'), true);
  assert.equal(db.queryLog.length, 5);

  // 5. Same summary edit on already-linked issue performs 2 reads and 0 writes
  db.queryLog.length = 0;
  const repeat = await onJiraIssueCreatedTrigger({
    eventType: 'avi:jira:created:issue',
    issue: { key: 'PROJA-11', fields: { summary: 'Hold REL-PA-402 immediately', project: { key: 'PROJA' } } },
  });
  assert.equal(repeat.linked, false);
  assert.equal(db.queryLog.length, 2);

  // 6. Moved issue in PROJB with same key prefix from OLD-1 still links in PROJB under art-jira-projb-old-1
  await upsertSupplier({ id: 'pb-sup', name: 'Reg B', tier: 'TIER_1', region: 'eu', riskRating: 30 }, 'PROJB');
  await upsertLot(
    {
      id: 'pb-lot-1',
      lotCode: 'REL-PB-9',
      partNumber: '@pb/core',
      partName: 'PB Core',
      supplierId: 'pb-sup',
      status: 'QUARANTINED',
      unitCount: 50,
      unitCostUsd: 20,
    },
    'PROJB',
  );
  const movedCreated = await onJiraIssueCreatedTrigger({
    eventType: 'avi:jira:created:issue',
    issue: { key: 'OLD-1', fields: { summary: 'Tracking REL-PB-9', project: { key: 'PROJB' } } },
  });
  assert.equal(movedCreated.linked, true);
  assert.equal(db.artifacts.has('art-jira-projb-old-1'), true);

  // 7. Wave 2.4 invariant remains enforced
  const unauthorizedSme = await recommendUnloadedSmeAction(
    { context: { extension: { projectKey: 'PROJB' } } },
    undefined,
  );
  assert.equal(unauthorizedSme.success, false);
  assert.match(unauthorizedSme.message, /runtime principal/i);
  assert.throws(() => {
    throw new ValidationError('ok');
  }, ValidationError);
});

test('Wave 3.1.1: Duplicate legacy artifacts fail closed, buildScopedJiraArtifactId enforces strict validation, and trigger validates keys/changelogs cleanly', async (t) => {
  const issues: Record<string, { projectKey?: unknown; summary?: string }> = {
    'LEG-10': { projectKey: 'LEGACY', summary: 'Single legacy issue' },
    'DUP-10': { projectKey: 'LEGACY', summary: 'Duplicate legacy issue' },
  };
  const { db } = setupWave31Mocks({
    permsByProject: {
      LEGACY: { BROWSE_PROJECTS: true, EDIT_ISSUES: true },
      PROJA: { BROWSE_PROJECTS: true, EDIT_ISSUES: true },
    },
    issues,
  });
  t.after(() => mock.restoreAll());

  await upsertSupplier({ id: 'leg-sup', name: 'Reg Leg', tier: 'TIER_1', region: 'us', riskRating: 40 }, 'LEGACY');
  await upsertLot(
    {
      id: 'leg-lot-1',
      lotCode: 'REL-LEG-1',
      partNumber: '@leg/auth',
      partName: 'Legacy Auth',
      supplierId: 'leg-sup',
      status: 'QUARANTINED',
      unitCount: 100,
      unitCostUsd: 40,
    },
    'LEGACY',
  );
  await upsertLot(
    {
      id: 'leg-lot-2',
      lotCode: 'REL-LEG-2',
      partNumber: '@leg/tls',
      partName: 'Legacy TLS',
      supplierId: 'leg-sup',
      status: 'AT_RISK',
      unitCount: 50,
      unitCostUsd: 30,
    },
    'LEGACY',
  );

  // Single valid legacy artifact is reused cleanly
  await upsertArtifact(
    { id: 'art-jira-leg-10', kind: 'JIRA_ISSUE', externalKey: 'LEG-10', title: 'Single Legacy', status: 'OPEN', url: '/browse/LEG-10' },
    'LEGACY',
  );
  assert.equal(await findProjectJiraArtifactIdByIssueKey('LEG-10', 'LEGACY'), 'art-jira-leg-10');

  // Seed two duplicate legacy artifacts for DUP-10 inside LEGACY
  await upsertArtifact(
    { id: 'art-jira-dup-10', kind: 'JIRA_ISSUE', externalKey: 'DUP-10', title: 'Legacy Dup A', status: 'OPEN', url: '/browse/DUP-10' },
    'LEGACY',
  );
  await upsertArtifact(
    { id: 'legacy-art-jira-dup-10', kind: 'JIRA_ISSUE', externalKey: 'DUP-10', title: 'Legacy Dup B', status: 'OPEN', url: '/browse/DUP-10' },
    'LEGACY',
  );

  // 1. Repository helper and lotService paths must fail closed on intra-project duplicates (no arbitrary LIMIT 1 / .find())
  await assert.rejects(
    () => findProjectJiraArtifactIdByIssueKey('DUP-10', 'LEGACY'),
    /Ambiguous duplicate Jira artifact links/i,
  );
  const edgeCountBefore = db.edges.size;
  const auditCountBefore = db.audits.length;
  await assert.rejects(
    () => linkJiraIssueToLot({ actorAccountId: 'lead-leg', lotId: 'leg-lot-1', issueKey: 'DUP-10', projectKey: 'LEGACY' }),
    /Ambiguous duplicate Jira artifact links/i,
  );
  assert.equal(db.edges.size, edgeCountBefore);
  assert.equal(db.audits.length, auditCountBefore);
  assert.equal(db.artifacts.get('art-jira-dup-10')?.title, 'Legacy Dup A');
  assert.equal(db.artifacts.get('legacy-art-jira-dup-10')?.title, 'Legacy Dup B');

  const lotCountBefore = db.lots.size;
  const supCountBefore = db.suppliers.size;
  await assert.rejects(
    () =>
      createCustomLotAndLineage({
        actorAccountId: 'lead-leg',
        projectKey: 'LEGACY',
        lotCode: 'REL-LEG-NEW',
        partNumber: '@leg/new',
        partName: 'New Leg Pkg',
        status: 'QUARANTINED',
        unitCount: 10,
        unitCostUsd: 20,
        newSupplierName: 'Should Not Persist',
        issueKey: 'DUP-10',
      }),
    /Ambiguous duplicate Jira artifact links/i,
  );
  assert.equal(db.lots.size, lotCountBefore);
  assert.equal(db.suppliers.size, supCountBefore);
  assert.equal(db.edges.size, edgeCountBefore);

  // Auto-link trigger also fails closed on duplicates without inserting a 3rd artifact or edge
  const artCountBeforeTrigger = db.artifacts.size;
  const dupTriggerRes = await onJiraIssueCreatedTrigger({
    eventType: 'avi:jira:created:issue',
    issue: { key: 'DUP-10', fields: { summary: 'Hold REL-LEG-1', project: { key: 'LEGACY' } } },
  });
  assert.equal(dupTriggerRes.linked, false);
  assert.equal(db.artifacts.size, artCountBeforeTrigger);
  assert.equal(db.edges.size, edgeCountBefore);

  // 2. Strict ID construction: deterministic <= 64 chars for max-length valid keys, rejects GLOBAL/malformed/whitespace
  const longId1 = buildScopedJiraArtifactId('LONGPROJECTKEY_12345', 'ABCDEFGHIJKLMNOP-12345678');
  const longId2 = buildScopedJiraArtifactId('LONGPROJECTKEY_12345', 'ABCDEFGHIJKLMNOP-12345678');
  assert.equal(longId1, longId2);
  assert.ok(longId1.length <= 64);
  assert.equal(assertSafeId(longId1, 'artifactId'), longId1);

  assert.throws(() => buildScopedJiraArtifactId('GLOBAL', 'PROJA-1'), ValidationError);
  assert.throws(() => buildScopedJiraArtifactId('123BAD', 'PROJA-1'), ValidationError);
  assert.throws(() => buildScopedJiraArtifactId('PROJ-A', 'PROJA-1'), ValidationError);
  assert.throws(() => buildScopedJiraArtifactId('PROJA', ' KAN-1'), ValidationError);
  assert.throws(() => buildScopedJiraArtifactId('PROJA', 'KAN 1'), ValidationError);
  assert.throws(() => buildScopedJiraArtifactId('PROJA', 'kan-1'), ValidationError);
  assert.throws(() => buildScopedJiraArtifactId('PROJA', '123-45'), ValidationError);

  // 3. Trigger input validation: malformed keys & invalid fallback prefixes execute ZERO SQL queries
  db.queryLog.length = 0;
  for (const badKey of ['123-45', 'foo$bar', 'KAN 1', ' KAN-1', 'GLOBAL-1', 'NOT_A_KEY']) {
    const res = await onJiraIssueCreatedTrigger({
      eventType: 'avi:jira:created:issue',
      issue: { key: badKey, fields: { summary: 'Hold REL-LEG-1' } },
    });
    assert.equal(res.linked, false);
  }
  assert.equal(db.queryLog.length, 0);

  // 4. Trigger changelog edge cases:
  // Missing changelog on update conservatively follows 1-query check
  await upsertSupplier({ id: 'pa-sup', name: 'Reg A', tier: 'TIER_1', region: 'us', riskRating: 40 }, 'PROJA');
  await upsertLot(
    {
      id: 'pa-lot-1',
      lotCode: 'REL-PA-1',
      partNumber: '@pa/jwt',
      partName: 'PA JWT',
      supplierId: 'pa-sup',
      status: 'QUARANTINED',
      unitCount: 100,
      unitCostUsd: 50,
    },
    'PROJA',
  );
  db.queryLog.length = 0;
  const missingChangelogUpdate = await onJiraIssueCreatedTrigger({
    eventType: 'avi:jira:updated:issue',
    issue: { key: 'PROJA-50', fields: { summary: 'Unrelated status change', project: { key: 'PROJA' } } },
  });
  assert.equal(missingChangelogUpdate.linked, false);
  assert.equal(db.queryLog.length, 1);

  // Created event carrying a changelog is still evaluated and links
  const createdWithChangelog = await onJiraIssueCreatedTrigger({
    eventType: 'avi:jira:created:issue',
    issue: { key: 'PROJA-51', fields: { summary: 'Hold REL-PA-1 now', project: { key: 'PROJA' } } },
    changelog: { items: [{ field: 'status', fromString: null, toString: 'Open' }] },
  });
  assert.equal(createdWithChangelog.linked, true);
  assert.equal(db.artifacts.has('art-jira-proja-proja-51'), true);
});
