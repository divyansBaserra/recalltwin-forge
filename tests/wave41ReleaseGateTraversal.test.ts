import test, { mock } from 'node:test';
import assert from 'node:assert/strict';
import api from '@forge/api';
import { sql, UpdateQueryResponse } from '@forge/sql';
import {
  computeBlastRadius,
  MAX_EDGES,
  MAX_VISITED_NODES,
} from '../src/domain/blastRadius';
import { BlastRadiusInput, ComponentLot, LotEdge } from '../src/domain/types';
import {
  evaluateIssueReleaseGate,
  validateReleaseGateTransition,
} from '../src/handlers/jiraGovernance';
import {
  checkLotClearanceAction,
  traceLotBlastRadiusAction,
} from '../src/handlers/rovoActions';
import {
  upsertArtifact,
  upsertAssembly,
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

class Wave41MemorySql {
  suppliers = new Map<string, SupRow>();
  lots = new Map<string, LotRow>();
  assemblies = new Map<string, AsmRow>();
  edges = new Map<string, EdgeRow>();
  artifacts = new Map<string, ArtRow>();
  audits: AuditRow[] = [];
  queryCount = 0;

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
      return { rows: [] };
    }
    this.queryCount += 1;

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
    if (query.startsWith('UPDATE rt_component_lots SET status = ?')) {
      const [status, id, scope] = params;
      const existing = this.lots.get(String(id));
      if (!existing || existing.project_key !== String(scope)) return this.okUpdate(0);
      this.lots.set(String(id), { ...existing, status: status as LotRow['status'] });
      return this.okUpdate(1);
    }
    if (query.startsWith('UPDATE rt_component_lots SET lot_code = ?')) {
      const [lot_code, part_number, part_name, supplier_id, firmware_version, status, unit_count, unit_cost_usd, id, scope] = params;
      const existing = this.lots.get(String(id));
      if (!existing || existing.project_key !== String(scope)) return this.okUpdate(0);
      this.lots.set(String(id), {
        id: String(id),
        lot_code: String(lot_code),
        part_number: String(part_number),
        part_name: String(part_name),
        supplier_id: String(supplier_id),
        firmware_version: firmware_version ? String(firmware_version) : null,
        status: status as LotRow['status'],
        unit_count: Number(unit_count),
        unit_cost_usd: Number(unit_cost_usd),
        project_key: String(scope),
      });
      return this.okUpdate(1);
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

function setupWave41Mocks(opts: {
  permsByProject?: Record<string, Record<string, boolean>>;
  issues?: Record<string, { projectKey?: string; summary?: string }>;
} = {}) {
  const db = new Wave41MemorySql();
  mock.method(sql, 'prepare', (stmt: string) => db.prepare(stmt));
  mock.method(sql, 'executeDDL', async () => ({ rows: [] }));
  mock.method(sql, 'executeRaw', async () => ({ rows: [] }));

  mock.method(api, 'asUser', () => ({
    requestJira: async (routeObj: { value?: string } | string) => {
      const path = typeof routeObj === 'string' ? routeObj : String(routeObj?.value ?? '');
      if (path.startsWith('/rest/api/3/mypermissions')) {
        const qIndex = path.indexOf('?');
        const sp = new URLSearchParams(qIndex >= 0 ? path.slice(qIndex + 1) : '');
        const permCsv = sp.get('permissions') ?? '';
        const issueKey = sp.get('issueKey');
        let projectKey = sp.get('projectKey') ?? '';
        if (!projectKey && issueKey) {
          const found = opts.issues?.[issueKey.toUpperCase()];
          projectKey = found?.projectKey ?? issueKey.split('-')[0];
        }
        const perms = opts.permsByProject?.[projectKey.toUpperCase()] ?? {};
        const permissions: Record<string, { havePermission: boolean }> = {};
        for (const p of permCsv.split(',').filter(Boolean)) {
          permissions[p] = { havePermission: Boolean(perms[p]) };
        }
        return { ok: true, status: 200, json: async () => ({ permissions }) };
      }
      if (path.startsWith('/rest/api/3/issue/')) {
        const key = decodeURIComponent(path.split('/rest/api/3/issue/')[1].split('?')[0]).toUpperCase();
        const found = opts.issues?.[key];
        if (!found) {
          return { ok: false, status: 404, json: async () => ({}) };
        }
        return {
          ok: true,
          status: 200,
          json: async () => ({
            key,
            fields: {
              summary: found.summary ?? key,
              status: { name: 'In Progress' },
              project: { key: found.projectKey ?? key.split('-')[0] },
            },
          }),
        };
      }
      return { ok: false, status: 404, json: async () => ({}) };
    },
  }));

  return { db };
}

function makeLot(id: string, status: ComponentLot['status'] = 'CLEARED'): ComponentLot {
  return {
    id,
    lotCode: `REL-${id.toUpperCase()}`,
    partNumber: `@acme/${id}`,
    partName: `npm:@acme/${id}@1.0.0`,
    supplierId: 'sup-npm',
    status,
    unitCount: 10,
    unitCostUsd: 10,
  };
}

test('Wave 4.1: parent package traversal discovers transitive child deps while preserving service blast radius and sibling isolation', () => {
  const dataset: BlastRadiusInput = {
    rootId: 'pkg-app',
    suppliers: [{ id: 'sup-npm', name: 'npm Registry', tier: 'TIER_1', region: 'Global', riskRating: 25 }],
    lots: [
      makeLot('dep-bad', 'QUARANTINED'),
      makeLot('pkg-mid', 'CLEARED'),
      makeLot('pkg-app', 'CLEARED'),
      makeLot('shared-lib', 'CLEARED'),
      makeLot('pkg-clean-app', 'CLEARED'),
      makeLot('pkg-other-bad', 'QUARANTINED'),
    ],
    assemblies: [
      {
        id: 'asm-api',
        name: 'Checkout API',
        productLine: 'Core Platform',
        regulatedStandard: 'SOC2_TYPE_II',
        slaPenaltyPerDayUsd: 5000,
        lotIds: ['pkg-app'],
      },
    ],
    artifacts: [
      { id: 'art-jira-app', kind: 'JIRA_ISSUE', externalKey: 'SEC-10', title: 'Release Checkout API' },
      { id: 'art-goal-app', kind: 'ATLASSIAN_GOAL', externalKey: 'GOAL-1', title: 'Zero Vulnerable Releases' },
    ],
    edges: [
      { sourceId: 'sup-npm', targetId: 'pkg-app', relation: 'SUPPLIES' },
      { sourceId: 'dep-bad', targetId: 'pkg-mid', relation: 'INSTALLED_IN' },
      { sourceId: 'pkg-mid', targetId: 'pkg-app', relation: 'INSTALLED_IN' },
      { sourceId: 'pkg-app', targetId: 'asm-api', relation: 'INSTALLED_IN' },
      { sourceId: 'pkg-app', targetId: 'art-jira-app', relation: 'TRACKED_IN_JIRA' },
      { sourceId: 'asm-api', targetId: 'art-goal-app', relation: 'BLOCKS_GOAL' },
      // Shared clean library consumed by BOTH pkg-clean-app and unrelated quarantined pkg-other-bad
      { sourceId: 'shared-lib', targetId: 'pkg-clean-app', relation: 'INSTALLED_IN' },
      { sourceId: 'shared-lib', targetId: 'pkg-other-bad', relation: 'INSTALLED_IN' },
    ],
  };

  // Inspecting parent package finds transitive child deps AND upstream service/goal
  const parentTrace = computeBlastRadius(dataset);
  assert.equal(parentTrace.truncated, false);
  const parentLotIds = new Set(parentTrace.affectedLots.map((l) => l.id));
  assert.equal(parentLotIds.has('pkg-app'), true);
  assert.equal(parentLotIds.has('pkg-mid'), true);
  assert.equal(parentLotIds.has('dep-bad'), true);
  assert.equal(parentLotIds.has('pkg-other-bad'), false);
  assert.deepEqual(parentTrace.affectedAssemblies.map((a) => a.id), ['asm-api']);
  assert.deepEqual(parentTrace.affectedArtifacts.map((a) => a.id).sort(), ['art-goal-app', 'art-jira-app']);

  // Starting from vulnerable child dep-bad still traces upward to parent packages and services
  const childTrace = computeBlastRadius({ ...dataset, rootId: 'dep-bad' });
  assert.equal(childTrace.truncated, false);
  const childLotIds = new Set(childTrace.affectedLots.map((l) => l.id));
  assert.equal(childLotIds.has('pkg-mid'), true);
  assert.equal(childLotIds.has('pkg-app'), true);
  assert.equal(childLotIds.has('pkg-clean-app'), false);
  assert.deepEqual(childTrace.affectedAssemblies.map((a) => a.id), ['asm-api']);

  // Clean parent using a clean shared library is NOT contaminated by sibling consumer pkg-other-bad
  const cleanParentTrace = computeBlastRadius({ ...dataset, rootId: 'pkg-clean-app' });
  assert.equal(cleanParentTrace.truncated, false);
  assert.deepEqual(
    cleanParentTrace.affectedLots.map((l) => l.id).sort(),
    ['pkg-clean-app', 'shared-lib'],
  );

  // Release gate blocks parent ticket because of transitive quarantined child dependency
  const blockedVerdict = evaluateIssueReleaseGate('SEC-10', 'Ship checkout release', dataset);
  assert.equal(blockedVerdict.result, false);
  assert.match(blockedVerdict.errorMessage ?? '', /REL-DEP-BAD/i);

  // Clean release is approved when complete and free of quarantined nodes
  const cleanVerdict = evaluateIssueReleaseGate('SEC-99', 'Release REL-PKG-CLEAN-APP', dataset);
  assert.equal(cleanVerdict.result, true);
});

test('Wave 4.1: handles cycles and duplicate edges without loops or duplicate graph entries', () => {
  const edges: LotEdge[] = [
    { sourceId: 'lot-a', targetId: 'lot-b', relation: 'INSTALLED_IN' },
    { sourceId: 'lot-b', targetId: 'lot-c', relation: 'INSTALLED_IN' },
    { sourceId: 'lot-c', targetId: 'lot-a', relation: 'INSTALLED_IN' },
    // Duplicate edges in input
    { sourceId: 'lot-a', targetId: 'lot-b', relation: 'INSTALLED_IN' },
    { sourceId: 'lot-c', targetId: 'lot-a', relation: 'INSTALLED_IN' },
  ];
  const dataset: BlastRadiusInput = {
    rootId: 'lot-a',
    suppliers: [],
    lots: [makeLot('lot-a', 'CLEARED'), makeLot('lot-b', 'CLEARED'), makeLot('lot-c', 'QUARANTINED')],
    assemblies: [],
    artifacts: [{ id: 'art-cycle', kind: 'JIRA_ISSUE', externalKey: 'CYC-1', title: 'Cycle release' }],
    edges: [...edges, { sourceId: 'lot-a', targetId: 'art-cycle', relation: 'TRACKED_IN_JIRA' }],
  };

  const result = computeBlastRadius(dataset);
  assert.equal(result.truncated, false);
  assert.equal(result.graphNodes.length, 4);
  assert.equal(new Set(result.graphNodes.map((n) => n.id)).size, 4);
  const edgeKeys = result.graphEdges.map((e) => `${e.sourceId}->${e.targetId}:${e.relation}`);
  assert.equal(edgeKeys.length, new Set(edgeKeys).size);
  assert.equal(edgeKeys.length, 4);

  const cycleGate = evaluateIssueReleaseGate('CYC-1', 'Check cyclic deps', dataset);
  assert.equal(cycleGate.result, false);
  assert.match(cycleGate.errorMessage ?? '', /REL-LOT-C/);
});

test('Wave 4.1: fails closed on maxHops, MAX_VISITED_NODES, MAX_EDGES, and missing root in Jira gate and Rovo clearance', async (t) => {
  const { db } = setupWave41Mocks({
    permsByProject: {
      PROJA: { BROWSE_PROJECTS: true },
      PROJB: {},
    },
    issues: {
      'PROJA-50': { projectKey: 'PROJA', summary: 'Deep dep check' },
      'PROJA-51': { projectKey: 'PROJA', summary: 'Check REL-PKG-DEEP-0 unlinked' },
      'PROJB-99': { projectKey: 'PROJB', summary: 'Unauthorized check' },
    },
  });
  t.after(() => mock.restoreAll());

  // 1. Depth truncation: 5-hop dependency chain (QUARANTINED at hop 5) exceeds default maxHops = 4
  const deepLots: ComponentLot[] = [
    makeLot('pkg-deep-0', 'CLEARED'),
    makeLot('pkg-deep-1', 'CLEARED'),
    makeLot('pkg-deep-2', 'CLEARED'),
    makeLot('pkg-deep-3', 'CLEARED'),
    makeLot('pkg-deep-4', 'CLEARED'),
    makeLot('pkg-deep-5', 'QUARANTINED'),
  ];
  const deepEdges: LotEdge[] = [
    { sourceId: 'pkg-deep-5', targetId: 'pkg-deep-4', relation: 'INSTALLED_IN' },
    { sourceId: 'pkg-deep-4', targetId: 'pkg-deep-3', relation: 'INSTALLED_IN' },
    { sourceId: 'pkg-deep-3', targetId: 'pkg-deep-2', relation: 'INSTALLED_IN' },
    { sourceId: 'pkg-deep-2', targetId: 'pkg-deep-1', relation: 'INSTALLED_IN' },
    { sourceId: 'pkg-deep-1', targetId: 'pkg-deep-0', relation: 'INSTALLED_IN' },
    { sourceId: 'pkg-deep-0', targetId: 'art-proja-50', relation: 'TRACKED_IN_JIRA' },
  ];
  const deepDataset: BlastRadiusInput = {
    rootId: 'pkg-deep-0',
    suppliers: [],
    lots: deepLots,
    assemblies: [],
    artifacts: [{ id: 'art-proja-50', kind: 'JIRA_ISSUE', externalKey: 'PROJA-50', title: 'Deep release' }],
    edges: deepEdges,
  };

  const depthTruncated = computeBlastRadius(deepDataset);
  assert.equal(depthTruncated.truncated, true);
  assert.match(depthTruncated.truncationReason ?? '', /4 hops/i);

  const fullDepth = computeBlastRadius({ ...deepDataset, maxHops: 6 });
  assert.equal(fullDepth.truncated, false);
  assert.equal(fullDepth.affectedLots.some((l) => l.id === 'pkg-deep-5'), true);

  // evaluateIssueReleaseGate must fail closed (never approve) when depth truncates
  const depthGate = evaluateIssueReleaseGate('PROJA-50', 'Ship release', deepDataset);
  assert.equal(depthGate.result, false);
  assert.match(depthGate.errorMessage ?? '', /incomplete|indeterminate/i);

  // 2. Node cap truncation (MAX_VISITED_NODES = 500)
  const manyLots: ComponentLot[] = [makeLot('pkg-star', 'CLEARED')];
  const starEdges: LotEdge[] = [{ sourceId: 'pkg-star', targetId: 'art-star', relation: 'TRACKED_IN_JIRA' }];
  for (let i = 0; i < MAX_VISITED_NODES + 5; i += 1) {
    const id = `dep-${i}`;
    manyLots.push(makeLot(id, 'CLEARED'));
    starEdges.push({ sourceId: id, targetId: 'pkg-star', relation: 'INSTALLED_IN' });
  }
  const nodeCapDataset: BlastRadiusInput = {
    rootId: 'pkg-star',
    suppliers: [],
    lots: manyLots,
    assemblies: [],
    artifacts: [{ id: 'art-star', kind: 'JIRA_ISSUE', externalKey: 'STAR-1', title: 'Star package' }],
    edges: starEdges,
  };
  const nodeCapBlast = computeBlastRadius(nodeCapDataset);
  assert.equal(nodeCapBlast.truncated, true);
  assert.equal(nodeCapBlast.graphNodes.length, MAX_VISITED_NODES);
  assert.match(nodeCapBlast.truncationReason ?? '', /500/);

  const nodeCapGate = evaluateIssueReleaseGate('STAR-1', 'Star check', nodeCapDataset);
  assert.equal(nodeCapGate.result, false);
  assert.match(nodeCapGate.errorMessage ?? '', /incomplete|indeterminate/i);

  // 3. Edge cap truncation (MAX_EDGES = 1000)
  const edgeCapLots: ComponentLot[] = [makeLot('pkg-edges', 'CLEARED')];
  const overflowEdges: LotEdge[] = [{ sourceId: 'pkg-edges', targetId: 'art-edges', relation: 'TRACKED_IN_JIRA' }];
  for (let i = 0; i < MAX_EDGES + 5; i += 1) {
    const id = `edge-dep-${i}`;
    if (i < 400) {
      edgeCapLots.push(makeLot(id, 'CLEARED'));
    }
    overflowEdges.push({ sourceId: id, targetId: 'pkg-edges', relation: 'INSTALLED_IN' });
  }
  const edgeCapDataset: BlastRadiusInput = {
    rootId: 'pkg-edges',
    suppliers: [],
    lots: edgeCapLots,
    assemblies: [],
    artifacts: [{ id: 'art-edges', kind: 'JIRA_ISSUE', externalKey: 'EDGE-1', title: 'Edge overflow' }],
    edges: overflowEdges,
  };
  const edgeCapBlast = computeBlastRadius(edgeCapDataset);
  assert.equal(edgeCapBlast.truncated, true);
  assert.ok(edgeCapBlast.graphEdges.length <= MAX_EDGES);
  assert.match(edgeCapBlast.truncationReason ?? '', /1000/);

  const edgeCapGate = evaluateIssueReleaseGate('EDGE-1', 'Edge check', edgeCapDataset);
  assert.equal(edgeCapGate.result, false);
  assert.match(edgeCapGate.errorMessage ?? '', /incomplete|indeterminate/i);

  // 4. Missing target lot in dataset (orphaned/unloaded link) fails closed instead of crashing or clearing
  const orphanDataset: BlastRadiusInput = {
    rootId: 'art-orphan',
    suppliers: [],
    lots: [makeLot('some-other-lot', 'CLEARED')],
    assemblies: [],
    artifacts: [{ id: 'art-orphan', kind: 'JIRA_ISSUE', externalKey: 'ORP-1', title: 'Orphaned link' }],
    edges: [{ sourceId: 'unloaded-lot', targetId: 'art-orphan', relation: 'TRACKED_IN_JIRA' }],
  };
  const orphanGate = evaluateIssueReleaseGate('ORP-1', 'Orphan gate', orphanDataset);
  assert.equal(orphanGate.result, false);
  assert.match(orphanGate.errorMessage ?? '', /indeterminate/i);

  const partialMultiLinkDataset: BlastRadiusInput = {
    rootId: 'art-multi-orphan',
    suppliers: [],
    lots: [makeLot('loaded-lot', 'CLEARED')],
    assemblies: [],
    artifacts: [{ id: 'art-multi-orphan', kind: 'JIRA_ISSUE', externalKey: 'ORP-2', title: 'Multi link with missing lot' }],
    edges: [
      { sourceId: 'loaded-lot', targetId: 'art-multi-orphan', relation: 'TRACKED_IN_JIRA' },
      { sourceId: 'unloaded-lot', targetId: 'art-multi-orphan', relation: 'TRACKED_IN_JIRA' },
    ],
  };
  const partialMultiGate = evaluateIssueReleaseGate('ORP-2', 'Partial multi link', partialMultiLinkDataset);
  assert.equal(partialMultiGate.result, false);
  assert.match(partialMultiGate.errorMessage ?? '', /indeterminate/i);

  // 5. DB-backed validateReleaseGateTransition & Rovo actions fail closed on truncated/deep graphs
  await upsertSupplier(
    { id: 'sup-npm', name: 'npm Registry', tier: 'TIER_1', region: 'Global', riskRating: 25 },
    'PROJA',
  );
  for (const l of deepLots) {
    // Keep pkg-deep-5 CLEARED in DB first so truncation (NOT quarantined lot) drives the block
    await upsertLot({ ...l, status: 'CLEARED' }, 'PROJA');
  }
  for (let i = 0; i < deepEdges.length - 1; i += 1) {
    await upsertEdge(deepEdges[i], 'PROJA');
  }
  await upsertArtifact(
    { id: 'art-proja-50', kind: 'JIRA_ISSUE', externalKey: 'PROJA-50', title: 'Deep release', url: '/browse/PROJA-50' },
    'PROJA',
  );
  await upsertEdge({ sourceId: 'pkg-deep-0', targetId: 'art-proja-50', relation: 'TRACKED_IN_JIRA' }, 'PROJA');

  // Linked issue hits hop-4 truncation (art -> pkg-0 -> pkg-1 -> pkg-2 -> pkg-3, truncates before pkg-4)
  const dbTruncatedGate = await validateReleaseGateTransition({
    issue: { key: 'PROJA-50', fields: { summary: 'Deep dep check', project: { key: 'PROJA' } } },
  });
  assert.equal(dbTruncatedGate.result, false);
  assert.match(dbTruncatedGate.errorMessage ?? '', /incomplete|indeterminate/i);
  assert.equal(db.audits.length, 1);
  assert.equal(db.audits[0].action_type, 'WORKFLOW_GATE_BLOCKED');
  assert.equal(db.audits[0].detail.includes('QUARANTINED'), false);

  const rovoTruncatedClearance = await checkLotClearanceAction({
    input: { issueKey: 'PROJA-50' },
    context: { extension: { projectKey: 'PROJA' } },
  });
  assert.equal(rovoTruncatedClearance.success, false);
  assert.match(rovoTruncatedClearance.message, /INDETERMINATE/i);
  const rovoData = rovoTruncatedClearance.data as { cleared?: boolean; indeterminate?: boolean; truncated?: boolean };
  assert.equal(rovoData.cleared, false);
  assert.equal(rovoData.indeterminate, true);
  assert.equal(rovoData.truncated, true);

  // Unlinked summary-mentioned issue PROJA-51 referencing REL-PKG-DEEP-0 also fails closed on truncation
  const rovoUnlinkedTruncated = await checkLotClearanceAction({
    input: { issueKey: 'PROJA-51' },
    context: { extension: { projectKey: 'PROJA' } },
  });
  assert.equal(rovoUnlinkedTruncated.success, false);
  assert.match(rovoUnlinkedTruncated.message, /INDETERMINATE/i);
  assert.equal((rovoUnlinkedTruncated.data as { cleared?: boolean }).cleared, false);

  // traceLotBlastRadiusAction notes [TRUNCATED: ...] transparently
  const traceRes = await traceLotBlastRadiusAction({
    input: { targetId: 'pkg-deep-0' },
    context: { extension: { projectKey: 'PROJA' } },
  });
  assert.equal(traceRes.success, true);
  assert.match(traceRes.message, /\[TRUNCATED:/);
  assert.equal((traceRes.data as { truncated?: boolean }).truncated, true);

  // If pkg-deep-3 (within 4 hops) is QUARANTINED, Rovo unlinked check BLOCKS due to child dep hold
  await upsertLot({ ...deepLots[3], status: 'QUARANTINED' }, 'PROJA');
  const rovoUnlinkedChildHold = await checkLotClearanceAction({
    input: { issueKey: 'PROJA-51' },
    context: { extension: { projectKey: 'PROJA' } },
  });
  assert.equal(rovoUnlinkedChildHold.success, true);
  assert.equal((rovoUnlinkedChildHold.data as { cleared?: boolean }).cleared, false);
  assert.match(rovoUnlinkedChildHold.message, /REL-PKG-DEEP-3/i);

  // Clear pkg-deep-3 and shorten chain to 3 hops -> normal complete traversal clears cleanly
  await upsertLot({ ...deepLots[3], status: 'CLEARED' }, 'PROJA');
  // Detach hop-4 by inserting a shallow cleared lot tracked by PROJA-52
  await upsertLot(makeLot('pkg-shallow', 'CLEARED'), 'PROJA');
  await upsertAssembly(
    {
      id: 'asm-shallow',
      name: 'Shallow Service',
      productLine: 'Web',
      regulatedStandard: 'SOC2_TYPE_II',
      slaPenaltyPerDayUsd: 2000,
      lotIds: ['pkg-shallow'],
    },
    'PROJA',
  );
  await upsertEdge({ sourceId: 'pkg-shallow', targetId: 'asm-shallow', relation: 'INSTALLED_IN' }, 'PROJA');
  await upsertArtifact(
    { id: 'art-proja-52', kind: 'JIRA_ISSUE', externalKey: 'PROJA-52', title: 'Shallow check' },
    'PROJA',
  );
  await upsertEdge({ sourceId: 'pkg-shallow', targetId: 'art-proja-52', relation: 'TRACKED_IN_JIRA' }, 'PROJA');

  const clearedGate = await validateReleaseGateTransition({
    issue: { key: 'PROJA-52', fields: { summary: 'Shallow check', project: { key: 'PROJA' } } },
  });
  assert.equal(clearedGate.result, true);

  const clearedRovo = await checkLotClearanceAction({
    input: { issueKey: 'PROJA-52' },
    context: { extension: { projectKey: 'PROJA' } },
  });
  assert.equal(clearedRovo.success, true);
  assert.equal((clearedRovo.data as { cleared?: boolean; truncated?: boolean }).cleared, true);
  assert.equal((clearedRovo.data as { truncated?: boolean }).truncated, false);

  // Linked Jira artifact pointing to an unloaded lot fails closed in both Jira gate and Rovo clearance
  await upsertArtifact(
    { id: 'art-proja-53', kind: 'JIRA_ISSUE', externalKey: 'PROJA-53', title: 'Orphaned DB link' },
    'PROJA',
  );
  await upsertEdge({ sourceId: 'unloaded-db-lot', targetId: 'art-proja-53', relation: 'TRACKED_IN_JIRA' }, 'PROJA');
  const dbOrphanGate = await validateReleaseGateTransition({
    issue: { key: 'PROJA-53', fields: { summary: 'Orphan link', project: { key: 'PROJA' } } },
  });
  assert.equal(dbOrphanGate.result, false);
  assert.match(dbOrphanGate.errorMessage ?? '', /indeterminate/i);

  const dbOrphanRovo = await checkLotClearanceAction({
    input: { issueKey: 'PROJA-53' },
    context: { extension: { projectKey: 'PROJA' } },
  });
  assert.equal(dbOrphanRovo.success, false);
  assert.match(dbOrphanRovo.message, /INDETERMINATE/i);
  assert.equal((dbOrphanRovo.data as { cleared?: boolean; indeterminate?: boolean }).cleared, false);
  assert.equal((dbOrphanRovo.data as { indeterminate?: boolean }).indeterminate, true);

  // 6. Existing authorization check still blocks unauthorized project reads with ZERO SQL queries
  const beforeCount = db.queryCount;
  const unauthRovo = await checkLotClearanceAction({
    input: { issueKey: 'PROJB-99' },
    context: { extension: { projectKey: 'PROJB' } },
  });
  assert.equal(unauthRovo.success, false);
  assert.match(unauthRovo.message, /BROWSE_PROJECTS/i);
  assert.equal(db.queryCount, beforeCount);
});
