import test, { mock } from 'node:test';
import assert from 'node:assert/strict';
import api from '@forge/api';
import { kvs } from '@forge/kvs';
import { sql, UpdateQueryResponse } from '@forge/sql';
import { IssueReleaseGateEvaluation } from '../src/domain/types';
import { validateReleaseGateTransition } from '../src/handlers/jiraGovernance';
import { uiResolverHandler } from '../src/handlers/uiResolver';
import { resetSchemaReadinessCacheForTest } from '../src/storage/schema';
import {
  MAX_BULK_HOLD_SELECTION,
  parsePartialBulkHoldError,
  resolveIssueGatePresentation,
  selectVisibleBulkBatch,
  summarizeBulkHoldOutcome,
  toggleBoundedBulkSelection,
} from '../static/ui/src/utils/issueGateDisplay';

class Wave51MemorySql {
  suppliers = new Map<string, Record<string, unknown>>();
  lots = new Map<string, Record<string, unknown>>();
  assemblies = new Map<string, Record<string, unknown>>();
  edges = new Map<string, Record<string, unknown>>();
  artifacts = new Map<string, Record<string, unknown>>();
  advisories = new Map<string, Record<string, unknown>>();
  packageFindings = new Map<string, Record<string, unknown>>();
  audits: Array<Record<string, unknown>> = [];
  failArtifactScopeLookup = false;
  failUpdateOnLotId: string | null = null;
  writeCount = 0;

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
    if (query.startsWith('UPDATE rt_component_lots SET status = ? WHERE id = ? AND project_key = ?')) {
      const [status, id, scope] = params.map(String);
      if (this.failUpdateOnLotId && id === this.failUpdateOnLotId) {
        throw new Error(`Simulated SQL failure updating ${id}`);
      }
      const r = this.lots.get(id);
      if (!r || r.project_key !== scope) return this.okUpdate(0);
      r.status = status;
      this.writeCount += 1;
      return this.okUpdate(1);
    }
    if (query.startsWith('SELECT id, name, product_line, regulated_standard, sla_penalty_per_day_usd FROM rt_assemblies WHERE project_key = ?')) {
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
    if (query.startsWith('SELECT id FROM rt_linked_artifacts WHERE project_key = ?')) {
      const [scope, q1, q2] = params.map((p) => String(p).toLowerCase());
      const matches = Array.from(this.artifacts.values()).filter(
        (r) =>
          String(r.project_key).toLowerCase() === scope &&
          (String(r.id).toLowerCase() === q1 || String(r.external_key).toLowerCase() === q2),
      );
      return { rows: matches.length === 1 ? [{ id: matches[0].id }] : [] };
    }
    if (query.startsWith('SELECT COUNT(*) AS match_count, MIN(id) AS single_id FROM rt_linked_artifacts')) {
      if (this.failArtifactScopeLookup) {
        throw new Error('Simulated SQL timeout looking up linked artifact scope');
      }
      const keyLower = String(params[0]).toLowerCase();
      const scope = String(params[1]).trim().toUpperCase();
      const matches = Array.from(this.artifacts.values()).filter(
        (r) =>
          r.kind === 'JIRA_ISSUE' &&
          String(r.external_key).toLowerCase() === keyLower &&
          String(r.project_key).trim().toUpperCase() === scope,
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
    if (query.includes('FROM rt_advisories WHERE project_key = ? AND id IN (')) {
      const scope = String(params[0]);
      const ids = new Set(params.slice(1).map(String));
      return { rows: Array.from(this.advisories.values()).filter((r) => r.project_key === scope && ids.has(String(r.id))) };
    }
    if (query.includes('FROM rt_advisories WHERE project_key = ? ORDER BY')) {
      const scope = String(params[0]);
      return { rows: Array.from(this.advisories.values()).filter((r) => r.project_key === scope) };
    }
    if (query.includes('FROM rt_package_findings WHERE project_key = ? AND lot_id IN (')) {
      const scope = String(params[0]);
      const lotIds = new Set(params.slice(1).map(String));
      return {
        rows: Array.from(this.packageFindings.values()).filter(
          (r) => r.project_key === scope && lotIds.has(String(r.lot_id)),
        ),
      };
    }
    if (query.includes('FROM rt_package_findings WHERE project_key = ? ORDER BY updated_at DESC')) {
      const scope = String(params[0]);
      return { rows: Array.from(this.packageFindings.values()).filter((r) => r.project_key === scope) };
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
      this.writeCount += 1;
      return { rows: [] };
    }
    return { rows: [] };
  }
}

function setupWave51Mocks(permsByProject: Record<string, Record<string, boolean>>) {
  const db = new Wave51MemorySql();
  const kvsStore = new Map<string, unknown>();

  mock.method(sql, 'executeDDL', (stmt: string) => db.executeDDL(stmt));
  mock.method(sql, 'prepare', (stmt: string) => db.prepare(stmt));
  mock.method(sql, 'executeRaw', async () => ({ rows: [] }));
  mock.method(kvs, 'get', async (k: string) => kvsStore.get(k) ?? null);
  mock.method(kvs, 'set', async (k: string, v: unknown) => {
    kvsStore.set(k, v);
  });
  mock.method(kvs, 'getSecret', async () => null);
  mock.method(kvs, 'setSecret', async () => {});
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
      return { ok: false, status: 404, json: async () => ({}) };
    },
  }));

  return { db, kvsStore };
}

test('Wave 5.1: issue-panel presentation never falls back to Cleared without authoritative evaluation', () => {
  const missingView = resolveIssueGatePresentation(undefined);
  assert.equal(missingView.badgeLabel, 'Status unavailable');
  assert.equal(missingView.badgeClass, 'rt-badge-AT_RISK');

  const unavailView = resolveIssueGatePresentation({
    status: 'UNAVAILABLE',
    reason: 'Storage unavailable',
    warnings: [],
    vulnerabilityCounts: { affected: 0, unknown: 0, fixed: 0, notAffected: 0 },
    findingsTruncated: false,
    policyMode: 'ADVISORY_WARNING',
    policyCorrupt: false,
  });
  assert.equal(unavailView.badgeLabel, 'Status unavailable');
  assert.equal(unavailView.badgeClass, 'rt-badge-AT_RISK');

  const blockedView = resolveIssueGatePresentation({
    status: 'BLOCKED',
    reason: 'Active vulnerability policy violation',
    warnings: [],
    vulnerabilityCounts: { affected: 2, unknown: 1, fixed: 0, notAffected: 0 },
    findingsTruncated: false,
    policyMode: 'ENFORCE_POLICY',
    policyCorrupt: false,
  });
  assert.equal(blockedView.badgeLabel, 'Blocked');
  assert.equal(blockedView.badgeClass, 'rt-badge-QUARANTINED');
  assert.equal(blockedView.vulnerabilityCounts?.affected, 2);

  const indetView = resolveIssueGatePresentation({
    status: 'INDETERMINATE',
    reason: 'Graph truncated at 4 hops',
    warnings: [],
    vulnerabilityCounts: { affected: 0, unknown: 1, fixed: 0, notAffected: 0 },
    findingsTruncated: false,
    policyMode: 'ADVISORY_WARNING',
    policyCorrupt: false,
  });
  assert.equal(indetView.badgeLabel, 'Indeterminate · Blocked');
  assert.equal(indetView.badgeClass, 'rt-badge-QUARANTINED');

  const clearedView = resolveIssueGatePresentation({
    status: 'CLEARED',
    reason: null,
    warnings: ['Advisory warning: CVE-2026-1'],
    vulnerabilityCounts: { affected: 1, unknown: 0, fixed: 1, notAffected: 0 },
    findingsTruncated: false,
    policyMode: 'ADVISORY_WARNING',
    policyCorrupt: false,
  });
  assert.equal(clearedView.badgeLabel, 'Cleared');
  assert.equal(clearedView.badgeClass, 'rt-badge-CLEARED');
  assert.equal(clearedView.warnings.length, 1);
});

test('Wave 5.1: getDashboardState aligns issue releaseGateEvaluation with real release gate across policy, quarantine, truncation, and failure', async (t) => {
  resetSchemaReadinessCacheForTest();
  const { db, kvsStore } = setupWave51Mocks({
    PROJA: { BROWSE_PROJECTS: true, EDIT_ISSUES: true },
  });
  t.after(() => mock.restoreAll());

  db.suppliers.set('sup-1', {
    id: 'sup-1',
    name: 'npm Registry',
    tier: 'TIER_1',
    region: 'global',
    risk_rating: 30,
    backup_supplier_id: null,
    max_weekly_capacity_units: 1000,
    project_key: 'PROJA',
  });
  db.lots.set('lot-root', {
    id: 'lot-root',
    lot_code: 'REL-ROOT-1',
    part_number: '@acme/gateway',
    part_name: 'Gateway SDK',
    supplier_id: 'sup-1',
    firmware_version: '1.0.0',
    status: 'CLEARED',
    unit_count: 100,
    unit_cost_usd: 50,
    project_key: 'PROJA',
  });
  db.artifacts.set('art-1', {
    id: 'art-1',
    kind: 'JIRA_ISSUE',
    external_key: 'PROJA-10',
    title: 'Release Gateway SDK',
    owner_account_id: null,
    owner_name: null,
    status: 'In Progress',
    url: '/browse/PROJA-10',
    project_key: 'PROJA',
  });
  db.edges.set('edge-1', {
    edge_key: 'lot-root->art-1:TRACKED_IN_JIRA',
    source_id: 'lot-root',
    target_id: 'art-1',
    relation: 'TRACKED_IN_JIRA',
    project_key: 'PROJA',
  });
  db.advisories.set('adv-1', {
    id: 'adv-1',
    project_key: 'PROJA',
    advisory_key_sha256: 'a'.repeat(64),
    source_name: 'NVD',
    primary_id: 'CVE-2026-9001',
    source_url: null,
    aliases_json: '[]',
    primary_severity: 'CRITICAL',
    cvss_version: '3.1',
    cvss_score: 9.8,
    cvss_vector: null,
    ratings_json: '[]',
    cwes_json: '[]',
    summary: 'Critical issue',
    description: null,
    references_json: '[]',
    recommendation_text: null,
    published_at: null,
    updated_at: null,
    ingested_updated_at: new Date().toISOString(),
  });
  db.packageFindings.set('fnd-1', {
    id: 'fnd-1',
    project_key: 'PROJA',
    lot_id: 'lot-root',
    advisory_id: 'adv-1',
    applicability_status: 'AFFECTED',
    match_confidence: 'EXACT_VERSION_RANGE',
    evidence_source: 'CYCLONEDX_AFFECTS',
    analysis_state: null,
    analysis_justification: null,
    analysis_detail: null,
    affected_range_raw: '>=1.0.0',
    fixed_version: null,
    fix_provenance: 'NONE',
    recommended_upgrade: null,
    source_sbom_id: null,
    created_by: 'sbom',
    updated_by: 'sbom',
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
  });
  db.packageFindings.set('fnd-2', {
    id: 'fnd-2',
    project_key: 'PROJA',
    lot_id: 'lot-root',
    advisory_id: 'adv-1',
    applicability_status: 'UNKNOWN',
    match_confidence: 'UNVERIFIED_HEURISTIC',
    evidence_source: 'CYCLONEDX_AFFECTS',
    analysis_state: null,
    analysis_justification: null,
    analysis_detail: null,
    affected_range_raw: null,
    fixed_version: null,
    fix_provenance: 'NONE',
    recommended_upgrade: null,
    source_sbom_id: null,
    created_by: 'sbom',
    updated_by: 'sbom',
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
  });

  // 1. Default ADVISORY_WARNING -> Cleared with advisory warning and exact counts
  const advisoryDash = (await uiResolverHandler(
    {
      call: { functionKey: 'getDashboardState', payload: {} },
      context: { extension: { project: { key: 'PROJA' }, issue: { key: 'PROJA-10' } } },
    },
    { principal: { accountId: 'lead-a' } },
  )) as { releaseGateEvaluation?: IssueReleaseGateEvaluation };
  assert.equal(advisoryDash.releaseGateEvaluation?.status, 'CLEARED');
  assert.equal(advisoryDash.releaseGateEvaluation?.vulnerabilityCounts.affected, 1);
  assert.equal(advisoryDash.releaseGateEvaluation?.vulnerabilityCounts.unknown, 1);
  assert.ok((advisoryDash.releaseGateEvaluation?.warnings.length ?? 0) >= 1);

  // 2. ENFORCE_POLICY blocking CRITICAL -> BLOCKED (even though lot.status === CLEARED)
  kvsStore.set('policy:vulngate:PROJA', {
    mode: 'ENFORCE_POLICY',
    blockOnAffectedSeverities: ['CRITICAL'],
    blockOnUnknownApplicability: false,
  });
  const enforcedDash = (await uiResolverHandler(
    {
      call: { functionKey: 'getDashboardState', payload: {} },
      context: { extension: { project: { key: 'PROJA' }, issue: { key: 'PROJA-10' } } },
    },
    { principal: { accountId: 'lead-a' } },
  )) as { releaseGateEvaluation?: IssueReleaseGateEvaluation };
  const realEnforcedGate = await validateReleaseGateTransition({
    issue: { key: 'PROJA-10', fields: { summary: 'Release', project: { key: 'PROJA' } } },
  });
  assert.equal(realEnforcedGate.result, false);
  assert.equal(enforcedDash.releaseGateEvaluation?.status, 'BLOCKED');
  assert.match(enforcedDash.releaseGateEvaluation?.reason ?? '', /CVE-2026-9001/);

  // 3. Corrupted policy -> BLOCKED (never Cleared)
  kvsStore.set('policy:vulngate:PROJA', { mode: 'CORRUPT_VALUE' });
  const corruptDash = (await uiResolverHandler(
    {
      call: { functionKey: 'getDashboardState', payload: {} },
      context: { extension: { project: { key: 'PROJA' }, issue: { key: 'PROJA-10' } } },
    },
    { principal: { accountId: 'lead-a' } },
  )) as { releaseGateEvaluation?: IssueReleaseGateEvaluation };
  assert.equal(corruptDash.releaseGateEvaluation?.status, 'BLOCKED');
  assert.equal(corruptDash.releaseGateEvaluation?.policyCorrupt, true);

  // 4. Incomplete traversal (>4 hops) -> INDETERMINATE (blocks even with ADVISORY_WARNING)
  kvsStore.set('policy:vulngate:PROJA', {
    mode: 'ADVISORY_WARNING',
    blockOnAffectedSeverities: ['CRITICAL'],
    blockOnUnknownApplicability: false,
  });
  let prevId = 'lot-root';
  for (let i = 1; i <= 5; i += 1) {
    const depId = `lot-dep-${i}`;
    db.lots.set(depId, {
      id: depId,
      lot_code: `REL-DEP-${i}`,
      part_number: `dep-${i}`,
      part_name: `Dep ${i}`,
      supplier_id: 'sup-1',
      firmware_version: '1.0.0',
      status: 'CLEARED',
      unit_count: 10,
      unit_cost_usd: 10,
      project_key: 'PROJA',
    });
    db.edges.set(`edge-dep-${i}`, {
      edge_key: `${depId}->${prevId}:INSTALLED_IN`,
      source_id: depId,
      target_id: prevId,
      relation: 'INSTALLED_IN',
      project_key: 'PROJA',
    });
    prevId = depId;
  }
  const truncatedDash = (await uiResolverHandler(
    {
      call: { functionKey: 'getDashboardState', payload: {} },
      context: { extension: { project: { key: 'PROJA' }, issue: { key: 'PROJA-10' } } },
    },
    { principal: { accountId: 'lead-a' } },
  )) as { releaseGateEvaluation?: IssueReleaseGateEvaluation };
  const realTruncGate = await validateReleaseGateTransition({
    issue: { key: 'PROJA-10', fields: { summary: 'Release', project: { key: 'PROJA' } } },
  });
  assert.equal(realTruncGate.result, false);
  assert.equal(truncatedDash.releaseGateEvaluation?.status, 'INDETERMINATE');

  // 5. Storage error during evaluation -> UNAVAILABLE (never Cleared)
  db.failArtifactScopeLookup = true;
  const unavailDash = (await uiResolverHandler(
    {
      call: { functionKey: 'getDashboardState', payload: {} },
      context: { extension: { project: { key: 'PROJA' }, issue: { key: 'PROJA-10' } } },
    },
    { principal: { accountId: 'lead-a' } },
  )) as { releaseGateEvaluation?: IssueReleaseGateEvaluation };
  assert.equal(unavailDash.releaseGateEvaluation?.status, 'UNAVAILABLE');
  assert.equal(resolveIssueGatePresentation(unavailDash.releaseGateEvaluation).badgeLabel, 'Status unavailable');
});

test('Wave 5.1: bulk hold enforces 10-item cap cleanly and reports exact success/failure counts', async (t) => {
  resetSchemaReadinessCacheForTest();
  const { db } = setupWave51Mocks({
    PROJA: { BROWSE_PROJECTS: true, EDIT_ISSUES: true },
  });
  t.after(() => mock.restoreAll());

  const ids = Array.from({ length: 12 }, (_, idx) => `lot-${idx + 1}`);
  for (let idx = 0; idx < ids.length; idx += 1) {
    db.lots.set(ids[idx], {
      id: ids[idx],
      lot_code: `REL-${idx + 1}`,
      part_number: `pkg-${idx + 1}`,
      part_name: `Package ${idx + 1}`,
      supplier_id: 'sup-1',
      firmware_version: '1.0.0',
      status: 'CLEARED',
      unit_count: 10,
      unit_cost_usd: 10,
      project_key: 'PROJA',
    });
  }

  // UI selection helpers enforce max 10
  const batch = selectVisibleBulkBatch(ids);
  assert.equal(batch.selectedIds.length, MAX_BULK_HOLD_SELECTION);
  assert.equal(batch.capped, true);
  assert.equal(toggleBoundedBulkSelection(batch.selectedIds, 'lot-11').length, 10);
  assert.equal(toggleBoundedBulkSelection(batch.selectedIds, 'lot-1').length, 9);

  // Outcome formatter never hides skipped items
  const partialOutcome = summarizeBulkHoldOutcome(4, { quarantinedCount: 2, lotCodes: ['REL-1', 'REL-2'] });
  assert.equal(partialOutcome.allSucceeded, false);
  assert.equal(partialOutcome.succeededCount, 2);
  assert.equal(partialOutcome.failedCount, 2);
  assert.match(partialOutcome.message, /2 succeeded, 2 skipped\/failed/i);

  const parsedErr = parsePartialBulkHoldError(
    4,
    new Error('Partial cascade hold failure at lot-3 (already quarantined: REL-1, REL-2): SQL failure'),
  );
  assert.equal(parsedErr.succeededCount, 2);
  assert.equal(parsedErr.failedCount, 2);

  // Backend cascadeHoldLotsAction rejects >10 unique IDs with zero SQL mutations
  db.writeCount = 0;
  await assert.rejects(
    () =>
      uiResolverHandler(
        {
          call: { functionKey: 'cascadeHoldLotsAction', payload: { lotIds: ids } },
          context: { extension: { project: { key: 'PROJA' } } },
        },
        { principal: { accountId: 'lead-a' } },
      ),
    /at most 10 unique package releases/i,
  );
  assert.equal(db.writeCount, 0);

  // Backend cascadeHoldLotsAction handles partial write error transparently while preserving succeeded count
  db.failUpdateOnLotId = 'lot-2';
  await assert.rejects(
    () =>
      uiResolverHandler(
        {
          call: { functionKey: 'cascadeHoldLotsAction', payload: { lotIds: ['lot-1', 'lot-2', 'lot-3'] } },
          context: { extension: { project: { key: 'PROJA' } } },
        },
        { principal: { accountId: 'lead-a' } },
      ),
    /already quarantined: REL-1\)/,
  );
  db.failUpdateOnLotId = null;

  // Exactly 10 valid IDs succeed cleanly
  const okRes = (await uiResolverHandler(
    {
      call: { functionKey: 'cascadeHoldLotsAction', payload: { lotIds: batch.selectedIds } },
      context: { extension: { project: { key: 'PROJA' } } },
    },
    { principal: { accountId: 'lead-a' } },
  )) as { quarantinedCount: number; lotCodes: string[] };
  assert.equal(okRes.quarantinedCount, 10);
  assert.equal(okRes.lotCodes.length, 10);
});
