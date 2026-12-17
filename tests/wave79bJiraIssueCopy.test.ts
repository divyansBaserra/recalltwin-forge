import test, { mock } from 'node:test';
import assert from 'node:assert/strict';
import api from '@forge/api';
import { kvs } from '@forge/kvs';
import { sql } from '@forge/sql';
import {
  buildPackageTrackingTaskTemplate,
  buildRemediationTaskTemplates,
  formatJiraGateStatus,
  formatJiraPackageLabel,
} from '../src/domain/jiraIssueTemplates';
import { ComponentLot } from '../src/domain/types';
import { createCapaJiraIssue } from '../src/services/atlassianSync';
import { seedRecallScenario } from '../src/services/demoSeeder';
import { createCustomLotAndLineage, spawnEightDActionPlan } from '../src/services/lotService';
import { resetSchemaReadinessCacheForTest } from '../src/storage/schema';

const MIGRATION_ROWS = [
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
].map((name, idx) => ({ id: idx + 1, name, migratedAt: new Date() }));

interface RecordedJiraIssueCreate {
  projectKey: string;
  issueType: string;
  summary: string;
  descriptionText: string;
}

class Wave79bMemorySql {
  suppliers = new Map<string, Record<string, unknown>>();
  lots = new Map<string, Record<string, unknown>>();
  identities = new Map<string, Record<string, unknown>>();
  assemblies = new Map<string, Record<string, unknown>>();
  edges = new Map<string, Record<string, unknown>>();
  artifacts = new Map<string, Record<string, unknown>>();
  audits: Array<Record<string, unknown>> = [];

  async executeDDL(statement: string): Promise<{ rows: unknown[] }> {
    const q = statement.replace(/\s+/g, ' ').trim();
    if (q === 'SELECT id, name, migratedAt FROM __migrations;') {
      return { rows: MIGRATION_ROWS };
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

  private run(query: string, params: unknown[]): { rows: unknown[] } {
    if (query.startsWith('SELECT id FROM rt_component_lots WHERE project_key = ?')) {
      const scope = String(params[0]).toLowerCase();
      const q1 = String(params[1]).toLowerCase();
      const q2 = String(params[2]).toLowerCase();
      const found = Array.from(this.lots.values()).find(
        (r) => String(r.project_key).toLowerCase() === scope && (String(r.id).toLowerCase() === q1 || String(r.lot_code).toLowerCase() === q2),
      );
      return { rows: found ? [{ id: found.id }] : [] };
    }
    if (query.startsWith('SELECT project_key, lot_code, part_number FROM rt_component_lots WHERE id = ?')) {
      const r = this.lots.get(String(params[0]));
      return { rows: r ? [{ project_key: r.project_key, lot_code: r.lot_code, part_number: r.part_number }] : [] };
    }
    if (query.startsWith('SELECT project_key FROM rt_suppliers WHERE id = ?')) {
      const r = this.suppliers.get(String(params[0]));
      return { rows: r ? [{ project_key: r.project_key }] : [] };
    }
    if (query.startsWith('SELECT project_key FROM rt_component_lots WHERE id = ?')) {
      const r = this.lots.get(String(params[0]));
      return { rows: r ? [{ project_key: r.project_key }] : [] };
    }
    if (query.startsWith('SELECT project_key FROM rt_assemblies WHERE id = ?')) {
      const r = this.assemblies.get(String(params[0]));
      return { rows: r ? [{ project_key: r.project_key }] : [] };
    }
    if (query.startsWith('SELECT project_key FROM rt_linked_artifacts WHERE id = ?')) {
      const r = this.artifacts.get(String(params[0]));
      return { rows: r ? [{ project_key: r.project_key }] : [] };
    }
    if (query.startsWith('SELECT project_key FROM rt_lot_edges WHERE edge_key = ?')) {
      const r = this.edges.get(String(params[0]));
      return { rows: r ? [{ project_key: r.project_key }] : [] };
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
    if (query.startsWith('SELECT id, project_key, lot_id, purl')) {
      const scope = String(params[0]);
      return { rows: Array.from(this.identities.values()).filter((r) => r.project_key === scope) };
    }
    if (query.startsWith('SELECT id, project_key, serial_number')) {
      return { rows: [] };
    }
    if (query.startsWith('SELECT id, project_key, sbom_document_id')) {
      return { rows: [] };
    }
    if (query.startsWith('SELECT id, project_key, source_lot_id')) {
      return { rows: [] };
    }
    if (query.startsWith('SELECT id, lot_id, actor_account_id, action_type, detail, created_at FROM rt_audit_events')) {
      const scope = String(params[0]);
      return { rows: this.audits.filter((a) => a.project_key === scope) };
    }
    if (query.startsWith('INSERT INTO rt_suppliers') || query.startsWith('UPDATE rt_suppliers')) {
      if (query.startsWith('INSERT INTO rt_suppliers')) {
        const [id, name, tier, region, risk_rating, backup_supplier_id, max_weekly_capacity_units, project_key] = params;
        this.suppliers.set(String(id), {
          id: String(id),
          name: String(name),
          tier,
          region,
          risk_rating,
          backup_supplier_id: backup_supplier_id ? String(backup_supplier_id) : null,
          max_weekly_capacity_units,
          project_key: String(project_key),
        });
      }
      return { rows: [] };
    }
    if (query.startsWith('INSERT INTO rt_component_lots')) {
      const [id, lot_code, part_number, part_name, supplier_id, firmware_version, status, unit_count, unit_cost_usd, project_key] = params;
      this.lots.set(String(id), {
        id: String(id),
        lot_code: String(lot_code),
        part_number: String(part_number),
        part_name: String(part_name),
        supplier_id: String(supplier_id),
        firmware_version: firmware_version ? String(firmware_version) : null,
        status,
        unit_count,
        unit_cost_usd,
        project_key: String(project_key),
      });
      return { rows: [] };
    }
    if (query.startsWith('INSERT INTO rt_assemblies')) {
      const [id, name, product_line, regulated_standard, sla_penalty_per_day_usd, project_key] = params;
      this.assemblies.set(String(id), {
        id: String(id),
        name: String(name),
        product_line,
        regulated_standard,
        sla_penalty_per_day_usd,
        project_key: String(project_key),
      });
      return { rows: [] };
    }
    if (query.startsWith('INSERT INTO rt_linked_artifacts')) {
      const [id, kind, external_key, title, owner_account_id, owner_name, status, url, project_key] = params;
      this.artifacts.set(String(id), {
        id: String(id),
        kind,
        external_key: String(external_key),
        title: String(title),
        owner_account_id,
        owner_name,
        status,
        url,
        project_key: String(project_key),
      });
      return { rows: [] };
    }
    if (query.startsWith('INSERT INTO rt_lot_edges')) {
      const [edge_key, source_id, target_id, relation, project_key] = params;
      this.edges.set(String(edge_key), {
        edge_key: String(edge_key),
        source_id: String(source_id),
        target_id: String(target_id),
        relation,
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

function extractAdfText(description: unknown): string {
  if (!description || typeof description !== 'object') return '';
  const content = (description as { content?: Array<{ content?: Array<{ text?: string }> }> }).content;
  if (!Array.isArray(content)) return '';
  return content
    .map((p) => (Array.isArray(p.content) ? p.content.map((c) => c.text ?? '').join('') : ''))
    .join('\n');
}

function setupWave79bMocks(issuePrefix = 'KAN') {
  resetSchemaReadinessCacheForTest();
  const db = new Wave79bMemorySql();
  const createdIssues: RecordedJiraIssueCreate[] = [];
  let seq = 100;

  mock.method(sql, 'prepare', (stmt: string) => db.prepare(stmt));
  mock.method(sql, 'executeDDL', (stmt: string) => db.executeDDL(stmt));
  mock.method(sql, 'executeRaw', async () => ({ rows: [] }));
  mock.method(kvs, 'get', async () => null);
  mock.method(kvs, 'set', async () => {});

  mock.method(api, 'asUser', () => ({
    requestJira: async (routeObj: { value?: string } | string, init?: { method?: string; body?: string }) => {
      const path = typeof routeObj === 'string' ? routeObj : String(routeObj?.value ?? '');
      if (path.startsWith('/rest/api/3/mypermissions')) {
        const qIndex = path.indexOf('?');
        const sp = new URLSearchParams(qIndex >= 0 ? path.slice(qIndex + 1) : '');
        const permissions: Record<string, { havePermission: boolean }> = {};
        for (const p of (sp.get('permissions') ?? '').split(',').filter(Boolean)) {
          permissions[p] = { havePermission: true };
        }
        return { ok: true, status: 200, json: async () => ({ permissions }) };
      }
      if (path.startsWith('/rest/api/3/issue/createmeta/')) {
        return { ok: true, status: 200, json: async () => ({ issueTypes: [{ name: 'Task', subtask: false }] }) };
      }
      if (path === '/rest/api/3/issue' && init?.method === 'POST') {
        const body = JSON.parse(init.body ?? '{}') as {
          fields?: {
            project?: { key?: string };
            issuetype?: { name?: string };
            summary?: string;
            description?: unknown;
          };
        };
        const projectKey = body.fields?.project?.key ?? issuePrefix;
        const issueType = body.fields?.issuetype?.name ?? '';
        const summary = body.fields?.summary ?? '';
        const descriptionText = extractAdfText(body.fields?.description);
        createdIssues.push({ projectKey, issueType, summary, descriptionText });
        seq += 1;
        return { ok: true, status: 201, json: async () => ({ id: String(seq), key: `${projectKey}-${seq}` }) };
      }
      if (path.includes('/rest/api/3/search/jql')) {
        return { ok: true, status: 200, json: async () => ({ issues: [] }) };
      }
      if (path.startsWith('/rest/api/3/issue/')) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            key: `${issuePrefix}-1`,
            fields: { summary: 'Existing ticket', status: { name: 'To Do' }, project: { key: issuePrefix } },
          }),
        };
      }
      return { ok: true, status: 200, json: async () => ({}) };
    },
  }));

  return { db, createdIssues };
}

function assertCleanJiraDescription(text: string, expectedPackage: string): void {
  const lines = text.split('\n').filter(Boolean);
  assert.equal(lines.length, 3, `Expected 3 short lines in:\n${text}`);
  assert.equal(lines[0], `Package: ${expectedPackage}`);
  assert.ok(lines[1].startsWith('Current status: '), `Missing status line in:\n${text}`);
  assert.ok(lines[2].startsWith('Next action: '), `Missing next action line in:\n${text}`);

  const bannedPatterns = [
    /\b8D-D[3456]/i,
    /CI\/CD/i,
    /\[Wave\b/i,
    /\bCDX-[A-Z0-9-]+\b/,
    /\bREL-[A-Z0-9-]+\b/,
    /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i,
    /\bverified artifact mirror\b/i,
    /\bgreen health checks\b/i,
    /\brouting production services\b/i,
    /\bSCA pipeline\b/i,
    /\bCVE-2026-4108\b/i,
    /\bImplement a robust\b/i,
    /\bEnhance the overall\b/i,
    /\bEnsure seamless\b/i,
    /\bWhat needs to be done:/i,
    /\bWhy it matters:/i,
    /\bDone when:/i,
  ];
  for (const rx of bannedPatterns) {
    assert.equal(rx.test(text), false, `Unexpected unconfirmed or boilerplate pattern ${rx} in:\n${text}`);
  }
}

test('Wave 7.9B: package display formatting and tracking Task template use plain release-safety language', () => {
  assert.equal(formatJiraPackageLabel({ lotCode: 'CDX-LODASH-916F', partNumber: 'lodash', partName: 'npm:lodash@4.17.21', firmwareVersion: '4.17.21' }), 'Lodash 4.17.21');
  assert.equal(
    formatJiraPackageLabel({
      lotCode: 'REL-2610-402B',
      partNumber: '@acme/auth-jwt',
      partName: '@acme/auth-jwt',
      firmwareVersion: 'v4.2.1',
    }),
    '@acme/auth-jwt v4.2.1',
  );
  assert.equal(formatJiraGateStatus('QUARANTINED'), 'On hold');
  assert.equal(formatJiraGateStatus('AT_RISK'), 'Needs review');
  assert.equal(formatJiraGateStatus('CLEARED'), 'Ready');

  const held = buildPackageTrackingTaskTemplate({
    lotCode: 'REL-2610-402B',
    partNumber: '@acme/auth-jwt',
    partName: '@acme/auth-jwt',
    firmwareVersion: 'v4.2.1',
    status: 'QUARANTINED',
    unitCount: 1850,
    sourceName: 'npm Upstream Registry',
    serviceNames: ['Checkout & Billing API'],
  });
  assert.equal(held.title, 'Release gate check for @acme/auth-jwt v4.2.1');
  assert.ok(held.title.length <= 200);
  assert.ok(held.description.length <= 1800);
  assertCleanJiraDescription(held.description, '@acme/auth-jwt v4.2.1');

  const atRisk = buildPackageTrackingTaskTemplate({
    lotCode: 'CDX-EXPRESS-1234',
    partNumber: 'express',
    partName: 'npm:express@4.18.2',
    firmwareVersion: '4.18.2',
    status: 'AT_RISK',
    unitCount: 1,
    serviceNames: [],
  });
  assert.equal(atRisk.title, 'Release gate check for Express 4.18.2');
  assert.ok(atRisk.description.includes('1 tracked deployment'));
  assertCleanJiraDescription(atRisk.description, 'Express 4.18.2');
});

test('Wave 7.9B: remediation Task templates avoid 8D jargon and unconfirmed infrastructure assumptions', () => {
  const lot: ComponentLot = {
    id: 'lot-express',
    lotCode: 'CDX-EXPRESS-D628327CF1AB',
    partNumber: 'express',
    partName: 'npm:express@4.18.2',
    supplierId: 'sup-npm',
    firmwareVersion: '4.18.2',
    status: 'QUARANTINED',
    unitCount: 12,
    unitCostUsd: 0,
  };

  const withoutBackup = buildRemediationTaskTemplates({
    lot,
    supplierName: 'npm Registry',
    affectedServices: ['Checkout API'],
    relatedPackageCount: 2,
  });
  assert.equal(withoutBackup.length, 3);
  assert.deepEqual(
    withoutBackup.map((t) => t.title),
    [
      'Review hold on Express 4.18.2',
      'Audit Express 4.18.2 security advisories',
      'Pick safe version for Express 4.18.2',
    ],
  );
  for (const task of withoutBackup) {
    assertCleanJiraDescription(task.description, 'Express 4.18.2');
    assert.equal(/\bmirror\b/i.test(task.title), false);
    assert.equal(/\bmirror\b/i.test(task.description), false);
  }

  const withRecordedBackup = buildRemediationTaskTemplates({
    lot: { ...lot, status: 'AT_RISK' },
    supplierName: 'npm Upstream Registry',
    backupSupplierName: 'Verified Private Registry',
    affectedServices: ['Checkout API'],
    relatedPackageCount: 0,
  });
  assert.equal(withRecordedBackup[0].title, 'Check hold scope for Express 4.18.2');
  assert.equal(withRecordedBackup[2].title, 'Switch Express 4.18.2 to Verified Private Registry or safe version');
  assert.ok(withRecordedBackup[2].description.includes('Verified Private Registry (backup for npm Upstream Registry)'));
  for (const task of withRecordedBackup) {
    assertCleanJiraDescription(task.description, 'Express 4.18.2');
  }
});

test('Wave 7.9B: package registration and remediation workflows emit consistent Jira Task copy and artifact titles', async (t) => {
  t.after(() => mock.restoreAll());
  const { db, createdIssues } = setupWave79bMocks('KAN');

  const reg = await createCustomLotAndLineage({
    actorAccountId: 'acc-reviewer',
    projectKey: 'KAN',
    lotCode: 'REL-CUSTOM-101',
    partNumber: 'lodash',
    partName: 'lodash',
    firmwareVersion: '4.17.20',
    status: 'AT_RISK',
    unitCount: 5,
    unitCostUsd: 100,
    newSupplierName: 'npm Registry',
    newSupplierRegion: 'Global',
    newAssemblyName: 'Billing API',
    autoCreateCapa: true,
  });

  assert.equal(createdIssues.length, 1);
  assert.equal(createdIssues[0].issueType, 'Task');
  assert.equal(createdIssues[0].summary, 'Release gate check for Lodash 4.17.20');
  assertCleanJiraDescription(createdIssues[0].descriptionText, 'Lodash 4.17.20');
  const savedArtifact = Array.from(db.artifacts.values()).find((a) => a.external_key === reg.linkedIssueKey);
  assert.equal(savedArtifact?.title, createdIssues[0].summary);

  const plan = await spawnEightDActionPlan({
    actorAccountId: 'acc-reviewer',
    projectKey: 'KAN',
    lotId: reg.lot.id,
  });
  assert.equal(plan.createdKeys.length, 3);
  assert.equal(createdIssues.length, 4);

  const remediationIssues = createdIssues.slice(1);
  for (const issue of remediationIssues) {
    assert.equal(issue.issueType, 'Task');
    assert.equal(/\b8D\b/i.test(issue.summary), false);
    assertCleanJiraDescription(issue.descriptionText, 'Lodash 4.17.20');
    assert.equal(/\bmirror\b/i.test(issue.descriptionText), false);
  }
  assert.deepEqual(
    remediationIssues.map((i) => i.summary),
    [
      'Check hold scope for Lodash 4.17.20',
      'Audit Lodash 4.17.20 security advisories',
      'Pick safe version for Lodash 4.17.20',
    ],
  );

  const singleTask = await spawnEightDActionPlan({
    actorAccountId: 'acc-reviewer',
    projectKey: 'KAN',
    lotId: reg.lot.id,
    mode: 'SINGLE_TASK',
  });
  assert.equal(singleTask.createdKeys.length, 1);
  assert.equal(createdIssues.length, 5);
  assert.equal(createdIssues[4].issueType, 'Task');
  assert.equal(createdIssues[4].summary, 'Release gate check for Lodash 4.17.20');
  assertCleanJiraDescription(createdIssues[4].descriptionText, 'Lodash 4.17.20');
});

test('Wave 7.9B: demo seeder creates clean Task copy matching linked artifact title without fabricated CVE text', async (t) => {
  t.after(() => mock.restoreAll());
  const { db, createdIssues } = setupWave79bMocks('KAN');

  const seeded = await seedRecallScenario({ actorAccountId: 'acc-demo', projectKey: 'KAN' });
  assert.equal(seeded.seededLots, 4);
  assert.equal(createdIssues.length, 1);
  assert.equal(createdIssues[0].issueType, 'Task');
  assert.equal(createdIssues[0].summary, 'Release gate check for @acme/auth-jwt v4.2.1');
  assertCleanJiraDescription(createdIssues[0].descriptionText, '@acme/auth-jwt v4.2.1');
  assert.ok(createdIssues[0].descriptionText.includes('Checkout & Billing API'));
  assert.ok(createdIssues[0].descriptionText.includes('from npm Upstream Registry'));

  const demoArtifact = Array.from(db.artifacts.values()).find((a) => a.external_key === seeded.createdIssueKey);
  assert.equal(demoArtifact?.title, createdIssues[0].summary);
});

function mockIssueTypeMetaAndPost(
  createmetaResponse: { ok: boolean; status: number; body: Record<string, unknown> },
  postResponse: { ok: boolean; status: number; body: Record<string, unknown> },
) {
  const postedIssueTypes: string[] = [];
  mock.method(api, 'asUser', () => ({
    requestJira: async (routeObj: { value?: string } | string, init?: { method?: string; body?: string }) => {
      const path = typeof routeObj === 'string' ? routeObj : String(routeObj?.value ?? '');
      if (path.startsWith('/rest/api/3/issue/createmeta/')) {
        return {
          ok: createmetaResponse.ok,
          status: createmetaResponse.status,
          json: async () => createmetaResponse.body,
        };
      }
      if (path === '/rest/api/3/issue' && init?.method === 'POST') {
        const body = JSON.parse(init.body ?? '{}') as { fields?: { issuetype?: { name?: string } } };
        postedIssueTypes.push(body.fields?.issuetype?.name ?? '');
        return {
          ok: postResponse.ok,
          status: postResponse.status,
          json: async () => postResponse.body,
        };
      }
      return { ok: true, status: 200, json: async () => ({}) };
    },
  }));
  return { postedIssueTypes };
}

test('Wave 7.9B audit: createCapaJiraIssue selects Task even when Epic or Story appears earlier in createmeta', async (t) => {
  t.after(() => mock.restoreAll());
  const { postedIssueTypes } = mockIssueTypeMetaAndPost(
    {
      ok: true,
      status: 200,
      body: {
        issueTypes: [
          { name: 'Epic', subtask: false, hierarchyLevel: 1 },
          { name: 'Story', subtask: false, hierarchyLevel: 0 },
          { name: 'Task', subtask: false, hierarchyLevel: 0 },
          { name: 'Sub-task', subtask: true, hierarchyLevel: -1 },
        ],
      },
    },
    { ok: true, status: 201, body: { id: '2001', key: 'KAN-2001' } },
  );

  const created = await createCapaJiraIssue(
    'KAN',
    'Review release gate for Express 4.18.2',
    'What needs to be done: Check Express 4.18.2 exposure.\n\nWhy it matters: Prevents shipping unreviewed packages.\n\nDone when: Decision recorded.\n\nTraceability: Release ID: CDX-EXP-1',
  );
  assert.equal(created?.key, 'KAN-2001');
  assert.deepEqual(postedIssueTypes, ['Task']);

  mock.restoreAll();
  const paginated = mockIssueTypeMetaAndPost(
    {
      ok: true,
      status: 200,
      body: {
        values: [
          { name: 'Epic', subtask: false, hierarchyLevel: 1 },
          { name: 'Task', subtask: false, hierarchyLevel: 0 },
        ],
      },
    },
    { ok: true, status: 201, body: { id: '2002', key: 'KAN-2002' } },
  );

  const createdFromValues = await createCapaJiraIssue(
    'KAN',
    'Review release gate for Lodash 4.17.21',
    'What needs to be done: Check Lodash 4.17.21 exposure.\n\nWhy it matters: Prevents shipping unreviewed packages.\n\nDone when: Decision recorded.\n\nTraceability: Release ID: CDX-LOD-1',
  );
  assert.equal(createdFromValues?.key, 'KAN-2002');
  assert.deepEqual(paginated.postedIssueTypes, ['Task']);
});

test('Wave 7.9B audit: createCapaJiraIssue never substitutes Epic or Story when Task is unavailable in createmeta', async (t) => {
  t.after(() => mock.restoreAll());
  const { postedIssueTypes } = mockIssueTypeMetaAndPost(
    {
      ok: true,
      status: 200,
      body: {
        issueTypes: [
          { name: 'Epic', subtask: false, hierarchyLevel: 1 },
          { name: 'Story', subtask: false, hierarchyLevel: 0 },
          { name: 'Bug', subtask: false, hierarchyLevel: 0 },
        ],
      },
    },
    { ok: false, status: 400, body: { errorMessages: ['Specify a valid issue type'] } },
  );

  const created = await createCapaJiraIssue(
    'KAN',
    'Review release gate for Express 4.18.2',
    'What needs to be done: Check Express 4.18.2 exposure.\n\nWhy it matters: Prevents shipping unreviewed packages.\n\nDone when: Decision recorded.\n\nTraceability: Release ID: CDX-EXP-2',
  );
  assert.equal(created, null);
  assert.deepEqual(postedIssueTypes, ['Task']);
});

test('Wave 7.9B audit: createCapaJiraIssue never selects subtask types and preserves failure handling when only subtasks exist', async (t) => {
  t.after(() => mock.restoreAll());
  const { postedIssueTypes } = mockIssueTypeMetaAndPost(
    {
      ok: true,
      status: 200,
      body: {
        issueTypes: [
          { name: 'Task', subtask: true, hierarchyLevel: -1 },
          { name: 'Sub-task', subtask: true, hierarchyLevel: -1 },
        ],
      },
    },
    { ok: false, status: 400, body: { errorMessages: ['Subtask cannot be created as top-level issue'] } },
  );

  const created = await createCapaJiraIssue(
    'KAN',
    'Review release gate for Express 4.18.2',
    'What needs to be done: Check Express 4.18.2 exposure.\n\nWhy it matters: Prevents shipping unreviewed packages.\n\nDone when: Decision recorded.\n\nTraceability: Release ID: CDX-EXP-3',
  );
  assert.equal(created, null);
  assert.deepEqual(postedIssueTypes, ['Task']);
});
