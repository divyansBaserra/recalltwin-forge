import test, { mock } from 'node:test';
import assert from 'node:assert/strict';
import api from '@forge/api';
import { kvs } from '@forge/kvs';
import { sql, UpdateQueryResponse } from '@forge/sql';
import { AdvisoryRecord, PackageFindingRecord, VulnerabilityGatePolicy } from '../src/domain/types';
import { uiResolverHandler } from '../src/handlers/uiResolver';
import { resetSchemaReadinessCacheForTest } from '../src/storage/schema';
import {
  buildManualTriagePayload,
  filterAndPaginateFindings,
  FINDINGS_PAGE_SIZE,
  resolvePolicyViewState,
  togglePolicySeverity,
} from '../static/ui/src/utils/vulnFindingsView';

function makeFinding(idx: number, overrides: Partial<PackageFindingRecord> = {}): PackageFindingRecord {
  return {
    id: `fnd-${idx}`,
    projectKey: 'PROJA',
    lotId: `lot-${(idx % 3) + 1}`,
    advisoryId: `adv-${(idx % 4) + 1}`,
    applicabilityStatus: idx % 4 === 0 ? 'AFFECTED' : idx % 4 === 1 ? 'UNKNOWN' : idx % 4 === 2 ? 'FIXED' : 'NOT_AFFECTED',
    matchConfidence: 'RANGE_EVALUATED',
    evidenceSource: 'CYCLONEDX_VULNERABILITIES',
    analysisState: null,
    analysisJustification: null,
    analysisDetail: idx === 5 ? 'Exploited endpoint unused in gateway' : null,
    affectedRangeRaw: '>=1.0.0',
    fixedVersion: idx % 4 === 2 ? '2.0.0' : null,
    fixProvenance: idx % 4 === 2 ? 'VERIFIED_ADVISORY_FIELD' : 'NONE',
    recommendedUpgrade: idx === 7 ? 'Pin >= 1.9.2' : null,
    sourceSbomId: 'sbom-1',
    createdBy: 'sbom',
    updatedBy: 'sbom',
    createdAt: '2026-12-01T00:00:00Z',
    updatedAt: '2026-12-01T00:00:00Z',
    ...overrides,
  };
}

test('Wave 5.2: vulnerability findings filtering and pagination handle >25 findings, counts, and no-results states', () => {
  const advisoriesById = new Map<string, AdvisoryRecord>([
    [
      'adv-1',
      {
        id: 'adv-1',
        projectKey: 'PROJA',
        advisoryKeySha256: 'a'.repeat(64),
        sourceName: 'NVD',
        primaryId: 'CVE-2026-0001',
        sourceUrl: null,
        aliasesJson: '[]',
        primarySeverity: 'CRITICAL',
        cvssVersion: '3.1',
        cvssScore: 9.8,
        cvssVector: null,
        ratingsJson: '[]',
        cwesJson: '[]',
        summary: 'Remote code execution',
        description: null,
        referencesJson: '[]',
        recommendationText: null,
        publishedAt: null,
        updatedAt: null,
        ingestedUpdatedAt: '2026-12-01T00:00:00Z',
      },
    ],
    [
      'adv-2',
      {
        id: 'adv-2',
        projectKey: 'PROJA',
        advisoryKeySha256: 'b'.repeat(64),
        sourceName: 'GHSA',
        primaryId: 'GHSA-1111',
        sourceUrl: null,
        aliasesJson: '[]',
        primarySeverity: 'HIGH',
        cvssVersion: '3.1',
        cvssScore: 7.5,
        cvssVector: null,
        ratingsJson: '[]',
        cwesJson: '[]',
        summary: 'Auth bypass',
        description: null,
        referencesJson: '[]',
        recommendationText: null,
        publishedAt: null,
        updatedAt: null,
        ingestedUpdatedAt: '2026-12-01T00:00:00Z',
      },
    ],
    [
      'adv-3',
      {
        id: 'adv-3',
        projectKey: 'PROJA',
        advisoryKeySha256: 'c'.repeat(64),
        sourceName: 'OSV',
        primaryId: 'CVE-2026-0003',
        sourceUrl: null,
        aliasesJson: '[]',
        primarySeverity: 'MEDIUM',
        cvssVersion: '3.1',
        cvssScore: 5.4,
        cvssVector: null,
        ratingsJson: '[]',
        cwesJson: '[]',
        summary: 'Regex DoS',
        description: null,
        referencesJson: '[]',
        recommendationText: null,
        publishedAt: null,
        updatedAt: null,
        ingestedUpdatedAt: '2026-12-01T00:00:00Z',
      },
    ],
  ]);
  const lotNamesById = new Map<string, string>([
    ['lot-1', 'REL-WEB-1'],
    ['lot-2', 'REL-AUTH-2'],
    ['lot-3', 'REL-JOB-3'],
  ]);

  const findings = Array.from({ length: 45 }, (_, i) => makeFinding(i));
  assert.equal(FINDINGS_PAGE_SIZE, 20);

  const page1 = filterAndPaginateFindings({
    findings,
    advisoriesById,
    lotNamesById,
    severityFilter: 'ALL',
    applicabilityFilter: 'ALL',
    page: 1,
  });
  assert.equal(page1.totalCount, 45);
  assert.equal(page1.filteredCount, 45);
  assert.equal(page1.totalPages, 3);
  assert.equal(page1.showingFrom, 1);
  assert.equal(page1.showingTo, 20);
  assert.equal(page1.visibleFindings.length, 20);

  // Findings beyond index 25 are cleanly accessible via pagination
  const page2 = filterAndPaginateFindings({
    findings,
    advisoriesById,
    lotNamesById,
    severityFilter: 'ALL',
    applicabilityFilter: 'ALL',
    page: 2,
  });
  assert.equal(page2.showingFrom, 21);
  assert.equal(page2.showingTo, 40);
  assert.equal(page2.visibleFindings[10].id, 'fnd-30');

  const page3Clamped = filterAndPaginateFindings({
    findings,
    advisoriesById,
    lotNamesById,
    severityFilter: 'ALL',
    applicabilityFilter: 'ALL',
    page: 99,
  });
  assert.equal(page3Clamped.currentPage, 3);
  assert.equal(page3Clamped.showingFrom, 41);
  assert.equal(page3Clamped.showingTo, 45);
  assert.equal(page3Clamped.visibleFindings.length, 5);

  // Filter by severity CRITICAL + applicability AFFECTED (idx % 4 === 0 => adv-1 & AFFECTED)
  const critAffected = filterAndPaginateFindings({
    findings,
    advisoriesById,
    lotNamesById,
    severityFilter: 'CRITICAL',
    applicabilityFilter: 'AFFECTED',
    page: 1,
  });
  assert.equal(critAffected.totalCount, 45);
  assert.equal(critAffected.filteredCount, 12);
  assert.ok(critAffected.visibleFindings.every((f) => f.advisoryId === 'adv-1' && f.applicabilityStatus === 'AFFECTED'));

  // Search query matches analysisDetail and recommendedUpgrade
  const detailMatch = filterAndPaginateFindings({
    findings,
    advisoriesById,
    lotNamesById,
    severityFilter: 'ALL',
    applicabilityFilter: 'ALL',
    searchQuery: 'gateway',
    page: 1,
  });
  assert.equal(detailMatch.filteredCount, 1);
  assert.equal(detailMatch.visibleFindings[0].id, 'fnd-5');

  // Missing advisories resolve cleanly to UNKNOWN severity
  const unknownSev = filterAndPaginateFindings({
    findings,
    advisoriesById,
    lotNamesById,
    severityFilter: 'UNKNOWN',
    applicabilityFilter: 'ALL',
    page: 1,
  });
  assert.ok(unknownSev.filteredCount > 0);
  assert.ok(unknownSev.visibleFindings.every((f) => f.advisoryId === 'adv-4'));

  // No-results filter state returns empty list without crashing
  const emptyRes = filterAndPaginateFindings({
    findings,
    advisoriesById,
    lotNamesById,
    severityFilter: 'INFO',
    applicabilityFilter: 'ALL',
    page: 2,
  });
  assert.equal(emptyRes.totalCount, 45);
  assert.equal(emptyRes.filteredCount, 0);
  assert.equal(emptyRes.showingFrom, 0);
  assert.equal(emptyRes.showingTo, 0);
  assert.equal(emptyRes.visibleFindings.length, 0);
});

test('Wave 5.2: policy state helpers distinguish READY, CORRUPT, and UNAVAILABLE honestly and edit severities canonically', () => {
  let sevs = togglePolicySeverity(['CRITICAL', 'HIGH'], 'MEDIUM');
  assert.deepEqual(sevs, ['CRITICAL', 'HIGH', 'MEDIUM']);
  sevs = togglePolicySeverity(sevs, 'HIGH');
  assert.deepEqual(sevs, ['CRITICAL', 'MEDIUM']);
  sevs = togglePolicySeverity(sevs, 'LOW');
  assert.deepEqual(sevs, ['CRITICAL', 'MEDIUM', 'LOW']);

  // Corrupt state never reports healthy default advisory state even if fallback policy object is passed
  const corrupt = resolvePolicyViewState({
    vulnerabilityPolicy: {
      mode: 'ADVISORY_WARNING',
      blockOnAffectedSeverities: ['CRITICAL', 'HIGH'],
      blockOnUnknownApplicability: false,
    },
    vulnerabilityPolicyCorrupt: true,
    vulnerabilityPolicyError: 'invalid policy.mode',
  });
  assert.equal(corrupt.status, 'CORRUPT');
  assert.equal(corrupt.savedPolicy, null);
  assert.match(corrupt.explanation, /fail closed/i);

  // Unavailable policy never implies active Advisory Warning
  const unavailable = resolvePolicyViewState({
    vulnerabilityPolicy: undefined,
    vulnerabilityPolicyCorrupt: false,
  });
  assert.equal(unavailable.status, 'UNAVAILABLE');
  assert.equal(unavailable.savedPolicy, null);
  assert.match(unavailable.statusLabel, /unavailable/i);

  // Ready Advisory Warning vs Enforce Gate
  const advisory = resolvePolicyViewState({
    vulnerabilityPolicy: {
      mode: 'ADVISORY_WARNING',
      blockOnAffectedSeverities: ['CRITICAL', 'HIGH'],
      blockOnUnknownApplicability: false,
    },
  });
  assert.equal(advisory.status, 'READY');
  assert.match(advisory.statusLabel, /Advisory Warning/i);

  const enforced = resolvePolicyViewState({
    vulnerabilityPolicy: {
      mode: 'ENFORCE_POLICY',
      blockOnAffectedSeverities: ['CRITICAL', 'MEDIUM'],
      blockOnUnknownApplicability: true,
    },
  });
  assert.equal(enforced.status, 'READY');
  assert.equal(enforced.statusLabel, 'Enforce Gate');
  assert.match(enforced.explanation, /CRITICAL, MEDIUM/);
  assert.match(enforced.explanation, /unknown applicability/i);
});

test('Wave 5.2: manual triage payload and policy actions integrate cleanly with backend validation and provenance guards', async (t) => {
  resetSchemaReadinessCacheForTest();
  const kvsStore = new Map<string, unknown>();
  const findings = new Map<string, Record<string, unknown>>();
  const audits: Array<Record<string, unknown>> = [];

  findings.set('fnd-edit-1', {
    id: 'fnd-edit-1',
    project_key: 'PROJA',
    lot_id: 'lot-1',
    advisory_id: 'adv-1',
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
    source_sbom_id: 'sbom-1',
    created_by: 'sbom',
    updated_by: 'sbom',
    created_at: '2026-12-01T00:00:00Z',
    updated_at: '2026-12-01T00:00:00Z',
  });

  const okUpdate = (matched: number): { rows: UpdateQueryResponse } => ({
    rows: {
      affectedRows: matched,
      fieldCount: 0,
      info: `Rows matched: ${matched}  Changed: ${matched}  Warnings: 0`,
      insertId: 0,
      serverStatus: 2,
      warningStatus: 0,
    },
  });

  mock.method(sql, 'executeDDL', async (statement: string) => {
    const q = statement.replace(/\s+/g, ' ').trim();
    if (q === 'SELECT id, name, migratedAt FROM __migrations;') {
      return {
        rows: ['v001_suppliers_and_lots', 'v020_advisories', 'v021_package_findings', 'v022_finding_observations'].map(
          (name, idx) => ({ id: idx + 1, name, migratedAt: new Date() }),
        ),
      };
    }
    return { rows: [] };
  });
  mock.method(sql, 'executeRaw', async () => ({ rows: [] }));
  mock.method(sql, 'prepare', (statement: string) => {
    const query = statement.replace(/\s+/g, ' ').trim();
    let params: unknown[] = [];
    const handle = {
      bindParams: (...args: unknown[]) => {
        params = args;
        return handle;
      },
      execute: async () => {
        if (query.startsWith('SELECT * FROM rt_package_findings WHERE id = ? AND project_key = ?')) {
          const [id, scope] = params.map(String);
          const row = findings.get(id);
          return { rows: row && row.project_key === scope ? [row] : [] };
        }
        if (query.startsWith("UPDATE rt_package_findings SET applicability_status = ?, evidence_source = 'MANUAL_TRIAGE'")) {
          const [status, fixedVer, fixProv, recUpgrade, detail, updatedBy, updatedAt, id, scope] = params;
          const row = findings.get(String(id));
          if (!row || row.project_key !== String(scope)) return okUpdate(0);
          Object.assign(row, {
            applicability_status: status,
            evidence_source: 'MANUAL_TRIAGE',
            fixed_version: fixedVer,
            fix_provenance: fixProv,
            recommended_upgrade: recUpgrade,
            analysis_detail: detail,
            updated_by: updatedBy,
            updated_at: updatedAt,
          });
          return okUpdate(1);
        }
        if (query.startsWith('INSERT INTO rt_audit_events')) {
          const [id, lot_id, actor_account_id, action_type, detail, created_at, project_key] = params;
          audits.push({ id, lot_id, actor_account_id, action_type, detail, created_at, project_key });
          return { rows: [] };
        }
        return { rows: [] };
      },
    };
    return handle;
  });

  mock.method(kvs, 'get', async (k: string) => kvsStore.get(k) ?? null);
  mock.method(kvs, 'set', async (k: string, v: unknown) => {
    kvsStore.set(k, v);
  });
  mock.method(api, 'asUser', () => ({
    requestJira: async (routeObj: { value?: string } | string) => {
      const path = typeof routeObj === 'string' ? routeObj : String(routeObj?.value ?? '');
      if (path.startsWith('/rest/api/3/mypermissions')) {
        return { ok: true, status: 200, json: async () => ({ permissions: { EDIT_ISSUES: { havePermission: true } } }) };
      }
      return { ok: false, status: 404, json: async () => ({}) };
    },
  }));
  t.after(() => mock.restoreAll());

  // Payload builder trims, caps, clears blanks to null, and never asserts VERIFIED_ADVISORY_FIELD
  const payload = buildManualTriagePayload({
    findingId: 'fnd-edit-1',
    applicabilityStatus: 'NOT_AFFECTED',
    recommendedUpgrade: '  Upgrade when convenient to 2.1.4  ',
    analysisDetail: '  Verified vulnerable code path is disabled by feature flag.  ',
  });
  assert.deepEqual(Object.keys(payload).sort(), [
    'analysisDetail',
    'applicabilityStatus',
    'findingId',
    'recommendedUpgrade',
  ]);
  assert.equal(payload.recommendedUpgrade, 'Upgrade when convenient to 2.1.4');
  assert.equal(payload.analysisDetail, 'Verified vulnerable code path is disabled by feature flag.');

  const blankCleared = buildManualTriagePayload({
    findingId: 'fnd-edit-1',
    applicabilityStatus: 'AFFECTED',
    recommendedUpgrade: '   ',
    analysisDetail: '',
  });
  assert.equal(blankCleared.recommendedUpgrade, null);
  assert.equal(blankCleared.analysisDetail, null);

  // Submitting UI payload to backend triageFindingAction never marks manual guidance as verified
  const triageRes = (await uiResolverHandler(
    {
      call: { functionKey: 'triageFindingAction', payload },
      context: { extension: { project: { key: 'PROJA' } } },
    },
    { principal: { accountId: 'lead-a' } },
  )) as { finding: PackageFindingRecord };
  assert.equal(triageRes.finding.applicabilityStatus, 'NOT_AFFECTED');
  assert.equal(triageRes.finding.fixProvenance, 'UNVERIFIED_RECOMMENDATION');
  assert.equal(triageRes.finding.fixedVersion, null);
  assert.equal(triageRes.finding.recommendedUpgrade, 'Upgrade when convenient to 2.1.4');
  assert.equal(triageRes.finding.analysisDetail, 'Verified vulnerable code path is disabled by feature flag.');
  assert.ok(audits.some((a) => a.action_type === 'FINDING_TRIAGE_UPDATED' && a.project_key === 'PROJA'));

  // Saving editable blockOnAffectedSeverities via setVulnerabilityPolicyAction persists exact custom list
  const policyRes = (await uiResolverHandler(
    {
      call: {
        functionKey: 'setVulnerabilityPolicyAction',
        payload: {
          policy: {
            mode: 'ENFORCE_POLICY',
            blockOnAffectedSeverities: ['CRITICAL', 'MEDIUM'],
            blockOnUnknownApplicability: true,
          },
        },
      },
      context: { extension: { project: { key: 'PROJA' } } },
    },
    { principal: { accountId: 'lead-a' } },
  )) as { policy: VulnerabilityGatePolicy };
  assert.deepEqual(policyRes.policy, {
    mode: 'ENFORCE_POLICY',
    blockOnAffectedSeverities: ['CRITICAL', 'MEDIUM'],
    blockOnUnknownApplicability: true,
  });
  assert.deepEqual(kvsStore.get('policy:vulngate:PROJA'), policyRes.policy);
});
