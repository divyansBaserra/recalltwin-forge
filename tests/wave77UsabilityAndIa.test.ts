import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { AdvisoryRecord, PackageFindingRecord } from '../src/domain/types';
import {
  buildCommandPaletteItems,
  filterCommandPaletteItems,
  formatHealthBadgeLabel,
  formatIdentityKindLabel,
  formatReadinessStepLabel,
  formatSyncChipLabel,
  formatTrackedDeployments,
  getContextualHoldAction,
  getNavItemMeta,
  getScopedLinkedJiraIssues,
  ISSUE_PANEL_GATE_SCOPE_NOTE,
  MCP_LOCAL_PREVIEW_NOTE,
  normalizeTabParam,
  parseAssignedOwnerFromAuditDetail,
  PRIMARY_WORKSPACES,
  RELEASE_HEALTH_STATES,
  resolveReleaseSubView,
  resolveReleaseVerdict,
  resolveWorkspaceForTab,
  WORKSPACE_NAV_GROUP_LABELS,
  WORKSPACE_NAV_ITEMS,
} from '../static/ui/src/utils/navigationModel';
import {
  computeSeverityBreakdown,
  filterAndPaginateFindings,
  resolvePolicyViewState,
} from '../static/ui/src/utils/vulnFindingsView';
import {
  describeApplicabilityPlain,
  formatAnalysisState,
  formatApplicabilityStatus,
  formatAuditAction,
  formatCorrelationMatchText,
  formatEvidenceSource,
  formatEvidenceSourcePlain,
  formatFriendlyTimestamp,
  formatImpactTier,
  formatMatchConfidence,
  formatPackageDisplayName,
  formatPackageParts,
  formatPackageRegistryLabel,
  formatPackageVersion,
  formatRegistryTrust,
  formatSbomFilename,
  formatSourceVerification,
  formatVulnerabilitySeverity,
  resolveActorDisplay,
  sanitizeAuditDetailText,
  buildActorNameMap,
} from '../static/ui/src/utils/editorialFormat';
import { selectVisibleBulkBatch } from '../static/ui/src/utils/issueGateDisplay';

const UI_ROOT = path.resolve(process.cwd(), 'static/ui/src');

function readUiSource(relPath: string): string {
  return fs.readFileSync(path.join(UI_ROOT, relPath), 'utf8');
}

test('Wave 7.7 IA: defines six tabs across two coherent navigation groups', () => {
  assert.equal(WORKSPACE_NAV_ITEMS.length, 6);
  assert.deepEqual(
    WORKSPACE_NAV_ITEMS.map((item) => item.tab),
    ['GRAPH', 'MATRIX', 'VULNS', 'SIMULATOR', 'TWG', 'AUDIT'],
  );

  assert.deepEqual(WORKSPACE_NAV_GROUP_LABELS, {
    GOVERNANCE: 'Release governance',
    OPERATIONS: 'Response & audit',
  });

  const governanceTabs = WORKSPACE_NAV_ITEMS.filter((i) => i.group === 'GOVERNANCE').map((i) => i.tab);
  const operationsTabs = WORKSPACE_NAV_ITEMS.filter((i) => i.group === 'OPERATIONS').map((i) => i.tab);
  assert.deepEqual(governanceTabs, ['GRAPH', 'MATRIX', 'VULNS']);
  assert.deepEqual(operationsTabs, ['SIMULATOR', 'TWG', 'AUDIT']);

  for (const item of WORKSPACE_NAV_ITEMS) {
    assert.ok(item.guidanceText.trim().length > 10, `${item.tab} should carry concise contextual guidance`);
    assert.equal(getNavItemMeta(item.tab).tab, item.tab);
  }
});

test('Wave 7.7 IA: preserves legacy ?tab=MATRIX and ?tab=TWG deep links plus aliases', () => {
  assert.equal(normalizeTabParam(undefined), 'GRAPH');
  assert.equal(normalizeTabParam(null), 'GRAPH');
  assert.equal(normalizeTabParam(''), 'GRAPH');
  assert.equal(normalizeTabParam('unknown'), 'GRAPH');

  assert.equal(normalizeTabParam('MATRIX'), 'MATRIX');
  assert.equal(normalizeTabParam('matrix'), 'MATRIX');
  assert.equal(normalizeTabParam('packages'), 'MATRIX');
  assert.equal(normalizeTabParam('sboms'), 'MATRIX');

  assert.equal(normalizeTabParam('VULNS'), 'VULNS');
  assert.equal(normalizeTabParam('findings'), 'VULNS');
  assert.equal(normalizeTabParam('policy'), 'VULNS');

  assert.equal(normalizeTabParam('TWG'), 'TWG');
  assert.equal(normalizeTabParam('owners'), 'TWG');
  assert.equal(normalizeTabParam('SIMULATOR'), 'SIMULATOR');
  assert.equal(normalizeTabParam('AUDIT'), 'AUDIT');
});

test('Wave 7.7 contextual hold: exposes only the action valid for current package status', () => {
  const whenCleared = getContextualHoldAction('CLEARED');
  assert.deepEqual(whenCleared, {
    targetStatus: 'QUARANTINED',
    label: 'Place on Hold',
    tone: 'danger',
  });

  const whenAtRisk = getContextualHoldAction('AT_RISK');
  assert.deepEqual(whenAtRisk, {
    targetStatus: 'QUARANTINED',
    label: 'Place on Hold',
    tone: 'danger',
  });

  const whenQuarantined = getContextualHoldAction('QUARANTINED');
  assert.deepEqual(whenQuarantined, {
    targetStatus: 'CLEARED',
    label: 'Release Hold',
    tone: 'success',
  });

  assert.equal(getContextualHoldAction(undefined).targetStatus, 'QUARANTINED');
});

test('Wave 7.7 truthful status & terminology: avoids Live/SQL/8D/FDA leaks in user-facing formatters', () => {
  assert.equal(formatSyncChipLabel('10:42:00 AM', 'KAN'), 'Synced 10:42:00 AM');
  assert.equal(formatSyncChipLabel('', 'KAN'), 'Project KAN');
  assert.equal(formatSyncChipLabel('', 'GLOBAL'), 'Workspace ready');
  assert.equal(formatSyncChipLabel('').toLowerCase().includes('live'), false);

  assert.match(MCP_LOCAL_PREVIEW_NOTE, /local UI preview/i);
  assert.match(MCP_LOCAL_PREVIEW_NOTE, /OAuth 2\.1/);
  assert.match(ISSUE_PANEL_GATE_SCOPE_NOTE, /company-managed \(classic\) workflow/i);

  assert.equal(formatReadinessStepLabel('D1', 'fallback'), '1. Assign owner');
  assert.equal(formatReadinessStepLabel('D4-D8', 'fallback'), '4. Publish report');
  assert.equal(formatIdentityKindLabel('PURL'), 'Verified PURL');
  assert.equal(formatIdentityKindLabel('LEGACY_COMPONENT'), 'Manual component (no PURL)');

  assert.equal(formatImpactTier('CLASS_I'), 'Tier 1 (Critical)');
  assert.equal(formatImpactTier('CLASS_II'), 'Tier 2 (High)');
  assert.equal(formatImpactTier('CLASS_III'), 'Tier 3 (Moderate)');

  assert.equal(formatEvidenceSource('CYCLONEDX_VULNERABILITIES'), 'CycloneDX advisory');
  assert.equal(formatEvidenceSource('MANUAL_TRIAGE'), 'Manual triage');
  assert.equal(formatMatchConfidence('EXACT_PURL_VERSION'), 'Exact version match');
  assert.equal(formatAuditAction('DOSSIER_PUBLISHED'), 'Published report');
  assert.equal(formatRegistryTrust('VERIFIED_PUBLIC'), 'Verified public registry');
  assert.equal(formatApplicabilityStatus('NOT_AFFECTED'), 'Not Affected');
  assert.equal(formatVulnerabilitySeverity('HIGH'), 'High');

  const renderedTerms = [
    formatImpactTier('CLASS_I'),
    formatImpactTier('CLASS_II'),
    formatImpactTier('CLASS_III'),
    formatReadinessStepLabel('D1', ''),
    formatReadinessStepLabel('D4-D8', ''),
    formatIdentityKindLabel('PURL'),
    formatIdentityKindLabel('LEGACY_COMPONENT'),
    formatAuditAction('DOSSIER_PUBLISHED'),
  ].join(' ');
  assert.equal(/\b(8D|FMEA|FDA|SEV-\d|rt_|Dossier)\b/.test(renderedTerms), false);
});

test('Wave 7.13 IA: simplifies primary nav to 3 workspaces while preserving all 6 legacy deep links', () => {
  assert.deepEqual(
    PRIMARY_WORKSPACES.map((w) => w.workspace),
    ['RELEASES', 'SECURITY', 'ACTIVITY'],
  );
  assert.deepEqual(
    PRIMARY_WORKSPACES.map((w) => w.label),
    ['Releases', 'Security & policy', 'Activity & setup'],
  );
  assert.equal(resolveWorkspaceForTab('GRAPH'), 'RELEASES');
  assert.equal(resolveWorkspaceForTab('MATRIX'), 'RELEASES');
  assert.equal(resolveWorkspaceForTab('SIMULATOR'), 'RELEASES');
  assert.equal(resolveWorkspaceForTab('TWG'), 'RELEASES');
  assert.equal(resolveWorkspaceForTab('VULNS'), 'SECURITY');
  assert.equal(resolveWorkspaceForTab('AUDIT'), 'ACTIVITY');

  assert.equal(resolveReleaseSubView('GRAPH'), 'OVERVIEW');
  assert.equal(resolveReleaseSubView('MATRIX'), 'PORTFOLIO');
  assert.equal(resolveReleaseSubView('SIMULATOR'), 'SIMULATOR');
  assert.equal(resolveReleaseSubView('TWG'), 'OWNER');

  const appSrc = readUiSource('App.tsx');
  const releasesSrc = readUiSource('components/ReleasesWorkspace.tsx');
  const issuePanelSrc = readUiSource('components/JiraIssuePanel.tsx');
  const vulnSrc = readUiSource('components/VulnerabilityPolicyPanel.tsx');
  const mcpSrc = readUiSource('components/McpConsolePanel.tsx');

  // Security & policy owns findings inbox, sorting, policy editor, and validator status
  assert.match(vulnSrc, /Release gate policy/);
  assert.match(vulnSrc, /Jira workflow transition validator/);
  assert.match(vulnSrc, /Vulnerability findings/);
  assert.match(vulnSrc, /filterAndPaginateFindings/);
  assert.match(vulnSrc, /aria-sort/);

  // Releases Master-Detail focuses on package list, hold actions, quick actions, and metadata
  assert.match(releasesSrc, /resolveReleaseVerdict/);
  assert.match(releasesSrc, /Affected service/);
  assert.match(releasesSrc, /Owner &amp; Jira linking/);
  assert.match(releasesSrc, /Dependencies/);
  assert.match(releasesSrc, /Fix options/);

  // Activity & setup places Audit log and SBOM history before secondary integrations
  const auditIdx = mcpSrc.indexOf('Audit log');
  const sbomIdx = mcpSrc.indexOf('SBOM documents');
  const webhookIdx = mcpSrc.indexOf('CI/CD webhook →');
  const mcpIdx = mcpSrc.indexOf('MCP &amp; Rovo tool preview');
  const twgIdx = mcpSrc.indexOf('Atlassian Teamwork Graph status');
  assert.ok(auditIdx >= 0 && sbomIdx > auditIdx && webhookIdx > sbomIdx && mcpIdx > webhookIdx && twgIdx > mcpIdx);
  assert.match(mcpSrc, /MCP_LOCAL_PREVIEW_NOTE/);

  // Independent narrow Jira Issue Panel uses authoritative evaluation and clean primary CTA
  assert.match(issuePanelSrc, /resolveIssueGatePresentation/);
  assert.match(issuePanelSrc, /ISSUE_PANEL_GATE_SCOPE_NOTE/);

  // App.tsx routes the 3 workspaces cleanly and avoids rt_ / Dossier leaks
  assert.match(appSrc, /activeWorkspace === 'SECURITY'/);
  assert.match(appSrc, /activeWorkspace === 'ACTIVITY'/);
  assert.match(appSrc, /<ReleasesWorkspace/);
  assert.match(appSrc, /<JiraIssuePanel/);
  assert.match(appSrc, /Optional demo dataset/);
  assert.match(appSrc, /for exploration only/);
  assert.equal(appSrc.includes('No rt_package_identities'), false);
  assert.equal(appSrc.includes('Publish Incident Dossier'), false);
});

test('Wave 7.9A product language: human-readable package identity, correlation, verification, and Technical details hierarchy', () => {
  assert.equal(
    formatPackageDisplayName({
      lotCode: 'CDX-EXPRESS-D628327CF1AB',
      partNumber: 'express',
      partName: 'npm:express@4.18.2',
      firmwareVersion: '4.18.2',
    }),
    'Express 4.18.2',
  );
  assert.equal(
    formatPackageDisplayName({
      lotCode: 'CDX-LODASH-916F323865CF',
      partNumber: 'lodash',
      partName: 'npm:lodash@4.17.21',
      firmwareVersion: '4.17.21',
    }),
    'Lodash 4.17.21',
  );
  assert.equal(
    formatPackageDisplayName({
      lotCode: 'REL-2610-402B',
      partNumber: '@acme/auth-jwt',
      partName: 'npm:@acme/auth-jwt@4.2.1',
      firmwareVersion: '4.2.1',
    }),
    '@acme/auth-jwt 4.2.1',
  );
  assert.equal(
    formatPackageDisplayName({
      lotCode: 'REL-2611-118A',
      partNumber: '@core/rate-limiter',
      partName: 'Redis Rate Limiter',
      firmwareVersion: '2.1.0',
    }),
    'Redis Rate Limiter 2.1.0',
  );

  assert.equal(formatPackageVersion({ firmwareVersion: '4.18.2' }, { versionString: '4.18.2' }), '4.18.2');
  assert.equal(
    formatPackageRegistryLabel({ ecosystem: 'npm', registryOrigin: 'https://registry.npmjs.org' }, { name: 'registry.npmjs.org' }),
    'npm',
  );

  assert.equal(formatSourceVerification(undefined).label, 'Source not verified');
  assert.equal(
    formatSourceVerification({ registryTrust: 'UNKNOWN', identityKind: 'LEGACY_COMPONENT' }).label,
    'Source not verified',
  );
  assert.equal(
    formatSourceVerification({ registryTrust: 'VERIFIED_PUBLIC', identityKind: 'PURL' }).label,
    'Source verified',
  );

  assert.equal(
    formatCorrelationMatchText(
      { contaminationProbabilityPct: 64, sharedSignals: ['Same Registry', 'Shared Service'] },
      'Lodash 4.17.21',
    ),
    'Lodash 4.17.21 (64% relationship match — same registry and shared service)',
  );
  assert.equal(formatAnalysisState('exploitable'), 'Exploitable');

  const appSrc = readUiSource('App.tsx');
  const releasesSrc = readUiSource('components/ReleasesWorkspace.tsx');
  const issuePanelSrc = readUiSource('components/JiraIssuePanel.tsx');
  const techSrc = readUiSource('components/TechnicalDetailsDisclosure.tsx');

  assert.equal(appSrc.includes('Digest:'), false);
  assert.equal(appSrc.includes('observed link(s)'), false);
  assert.equal(releasesSrc.includes('Digest:'), false);
  assert.equal(releasesSrc.includes('None recorded'), false);
  assert.match(releasesSrc, /<TechnicalDetailsDisclosure/);
  assert.match(issuePanelSrc, /<TechnicalDetailsDisclosure/);
  assert.match(techSrc, /Technical details/);
  assert.match(techSrc, /Copy/);
});

test('Wave 7.10+7.13 redesign: plain-language workflows, progressive disclosure, confirmations, routing safety, verdict & sorting', () => {
  assert.equal(describeApplicabilityPlain('AFFECTED'), 'Affects this release');
  assert.equal(describeApplicabilityPlain('UNKNOWN'), 'Needs applicability check');
  assert.equal(describeApplicabilityPlain('FIXED'), 'Fixed in newer version');
  assert.equal(describeApplicabilityPlain('NOT_AFFECTED'), 'Confirmed not affected');
  assert.equal(formatEvidenceSourcePlain('CYCLONEDX_VULNERABILITIES'), 'Reported in package advisory');
  assert.equal(formatEvidenceSourcePlain('MANUAL_TRIAGE'), 'Reviewed by team');
  assert.ok(formatFriendlyTimestamp('2026-12-14T11:05:12Z').includes('2026'));

  // Release verdict fail-closed & honest checks
  assert.equal(
    resolveReleaseVerdict({ status: 'QUARANTINED', openFindingsCount: 1, affectedCount: 1, unknownCount: 0 }).tone,
    'BLOCKED',
  );
  assert.equal(
    resolveReleaseVerdict({ status: 'CLEARED', openFindingsCount: 0, affectedCount: 0, unknownCount: 0, policyCorrupt: true }).tone,
    'BLOCKED',
  );
  assert.equal(
    resolveReleaseVerdict({ status: 'CLEARED', openFindingsCount: 0, affectedCount: 0, unknownCount: 0, truncated: true }).tone,
    'BLOCKED',
  );
  assert.equal(
    resolveReleaseVerdict({ status: 'CLEARED', openFindingsCount: 1, affectedCount: 1, unknownCount: 0, matchesBlockingPolicy: true }).tone,
    'BLOCKED',
  );
  assert.equal(
    resolveReleaseVerdict({ status: 'CLEARED', openFindingsCount: 0, affectedCount: 0, unknownCount: 0 }).tone,
    'CLEARED',
  );

  // Findings sorting by severity and package
  const advisoriesById = new Map<string, AdvisoryRecord>([
    [
      'a1',
      {
        id: 'a1',
        projectKey: 'KAN',
        advisoryKeySha256: '1'.repeat(64),
        sourceName: 'NVD',
        primaryId: 'CVE-2024-1',
        sourceUrl: null,
        aliasesJson: '[]',
        primarySeverity: 'LOW',
        cvssVersion: '3.1',
        cvssScore: 3.1,
        cvssVector: null,
        ratingsJson: '[]',
        cwesJson: '[]',
        summary: 'Low issue',
        description: null,
        referencesJson: '[]',
        recommendationText: null,
        publishedAt: null,
        updatedAt: '2026-01-01T00:00:00Z',
        ingestedUpdatedAt: '2026-01-01T00:00:00Z',
      },
    ],
    [
      'a2',
      {
        id: 'a2',
        projectKey: 'KAN',
        advisoryKeySha256: '2'.repeat(64),
        sourceName: 'NVD',
        primaryId: 'CVE-2026-2',
        sourceUrl: null,
        aliasesJson: '[]',
        primarySeverity: 'CRITICAL',
        cvssVersion: '3.1',
        cvssScore: 9.8,
        cvssVector: null,
        ratingsJson: '[]',
        cwesJson: '[]',
        summary: 'Critical issue',
        description: null,
        referencesJson: '[]',
        recommendationText: null,
        publishedAt: null,
        updatedAt: '2026-01-01T00:00:00Z',
        ingestedUpdatedAt: '2026-01-01T00:00:00Z',
      },
    ],
  ]);
  const findings: PackageFindingRecord[] = [
    {
      id: 'f1',
      projectKey: 'KAN',
      lotId: 'lot-b',
      advisoryId: 'a1',
      applicabilityStatus: 'NOT_AFFECTED',
      evidenceSource: 'MANUAL_TRIAGE',
      matchConfidence: 'RANGE_EVALUATED',
      analysisState: null,
      analysisJustification: null,
      analysisDetail: null,
      affectedRangeRaw: null,
      fixedVersion: null,
      fixProvenance: 'NONE',
      recommendedUpgrade: null,
      sourceSbomId: null,
      createdBy: 'tester',
      updatedBy: 'tester',
      createdAt: '2026-01-01T00:00:00Z',
      updatedAt: '2026-01-01T00:00:00Z',
    },
    {
      id: 'f2',
      projectKey: 'KAN',
      lotId: 'lot-a',
      advisoryId: 'a2',
      applicabilityStatus: 'AFFECTED',
      evidenceSource: 'CYCLONEDX_VULNERABILITIES',
      matchConfidence: 'EXACT_PURL_VERSION',
      analysisState: null,
      analysisJustification: null,
      analysisDetail: null,
      affectedRangeRaw: null,
      fixedVersion: null,
      fixProvenance: 'NONE',
      recommendedUpgrade: null,
      sourceSbomId: null,
      createdBy: 'sbom',
      updatedBy: 'sbom',
      createdAt: '2026-01-01T00:00:00Z',
      updatedAt: '2026-01-01T00:00:00Z',
    },
  ];
  const lotNamesById = new Map([['lot-a', 'Alpha 1.0.0'], ['lot-b', 'Zeta 2.0.0']]);
  const sortedBySev = filterAndPaginateFindings({
    findings,
    advisoriesById,
    lotNamesById,
    severityFilter: 'ALL',
    applicabilityFilter: 'ALL',
    sortBy: 'SEVERITY',
    sortDir: 'asc',
    page: 1,
  });
  assert.deepEqual(sortedBySev.visibleFindings.map((f) => f.id), ['f2', 'f1']);
  const sortedByPkgDesc = filterAndPaginateFindings({
    findings,
    advisoriesById,
    lotNamesById,
    severityFilter: 'ALL',
    applicabilityFilter: 'ALL',
    sortBy: 'PACKAGE',
    sortDir: 'desc',
    page: 1,
  });
  assert.deepEqual(sortedByPkgDesc.visibleFindings.map((f) => f.id), ['f1', 'f2']);

  const appSrc = readUiSource('App.tsx');
  const releasesSrc = readUiSource('components/ReleasesWorkspace.tsx');
  const vulnSrc = readUiSource('components/VulnerabilityPolicyPanel.tsx');
  const simSrc = readUiSource('components/SimulationPanel.tsx');
  const mcpSrc = readUiSource('components/McpConsolePanel.tsx');

  // Async history initialization does not override user tab clicks
  assert.match(appSrc, /userSelectedTabRef/);
  assert.match(appSrc, /selectTab\(/);

  // Release verdict first, no duplicated KPI grids, clean top nav
  assert.equal(appSrc.includes('rt-kpi-grid'), false);
  assert.match(releasesSrc, /Affected service/);
  assert.match(releasesSrc, /Dependencies/);

  // Progressive disclosure across views
  assert.match(vulnSrc, /Configure rules &amp; severity thresholds/);
  assert.match(simSrc, /Adjust assumptions/);
  assert.match(mcpSrc, /Configure integrations/);

  // Findings first & clean zero-findings copy
  const vulnCardIdx = vulnSrc.indexOf('Vulnerability findings');
  const policyCardIdx = vulnSrc.indexOf('Release gate policy');
  assert.ok(vulnCardIdx >= 0 && policyCardIdx > vulnCardIdx);
  assert.match(vulnSrc, /No security issues recorded for this project/i);

  // Confirmations & plain language
  assert.match(releasesSrc, /Confirm &amp; create 3 tasks/);
  assert.match(releasesSrc, /Confirm hold/);
  assert.match(releasesSrc, /Confirm \{holdAction\.label\}/);

  // Jargon eliminated from primary actions
  for (const src of [appSrc, releasesSrc, vulnSrc, simSrc, mcpSrc]) {
    assert.equal(src.includes('Cascade hold'), false);
    assert.equal(src.includes('Model impact'), false);
    assert.equal(src.includes('Model Backup Reroute'), false);
    assert.equal(src.includes('Fallback Mirror'), false);
    assert.equal(src.includes('Freeze Deploys'), false);
  }
});

test('Wave 7.11 data integrity: isolates per-release Jira issues/owners, honest policy headers, package identity sync, and chart copy', () => {
  const edges = [{ sourceId: 'lot-express', targetId: 'art-kan9', relation: 'TRACKED_IN_JIRA' as const }];
  const artifacts = [
    {
      id: 'art-kan9',
      kind: 'JIRA_ISSUE' as const,
      externalKey: 'KAN-9',
      title: 'Review release hold for Express',
      status: 'To Do',
      ownerName: undefined,
    },
    {
      id: 'art-other',
      kind: 'JIRA_ISSUE' as const,
      externalKey: 'KAN-42',
      title: 'Unrelated project ticket',
      status: 'In Progress',
      ownerName: 'Alex Kim',
    },
  ];
  const auditEvents = [
    {
      lot_id: 'lot-express',
      action_type: 'SME_ASSIGNED',
      detail: 'Assigned Priya Nair to KAN-9 (Platform Reliability | 1 active Jira items | domain fit 38/40)',
    },
    {
      lot_id: 'lot-lodash',
      action_type: 'SME_ASSIGNED',
      detail: 'Assigned Wrong Owner to KAN-9 (should not attach to KAN-9 for lodash)',
    },
  ];

  // Unlinked Lodash must not inherit Express's KAN-9 issue or owner
  assert.deepEqual(
    getScopedLinkedJiraIssues({ lotId: 'lot-lodash', lotCode: 'CDX-LODASH-1', edges, artifacts, auditEvents }),
    [],
  );

  // Linked Express resolves KAN-9 plus SME_ASSIGNED owner when ownerName is empty on SQL row
  assert.deepEqual(
    getScopedLinkedJiraIssues({ lotId: 'lot-express', lotCode: 'CDX-EXPRESS-1', edges, artifacts, auditEvents }),
    [
      {
        externalKey: 'KAN-9',
        title: 'Review release hold for Express',
        status: 'To Do',
        ownerName: 'Priya Nair',
      },
    ],
  );
  assert.equal(parseAssignedOwnerFromAuditDetail('Assigned Priya Nair to KAN-9 (fit)', 'KAN-9'), 'Priya Nair');
  assert.equal(parseAssignedOwnerFromAuditDetail('Assigned Priya Nair to KAN-9 (fit)', 'KAN-10'), undefined);

  // SBOM 1-unit / $1 defaults are labeled as default estimates
  assert.equal(formatTrackedDeployments(1, 1), '1 tracked deployment (default estimate)');
  assert.equal(formatTrackedDeployments(1850, 120), '1,850 tracked deployments');

  // Corrupt policy status must not reuse Warning mode explanation
  const corruptView = resolvePolicyViewState({
    vulnerabilityPolicyCorrupt: true,
    vulnerabilityPolicyError: 'invalid JSON',
  });
  assert.equal(corruptView.status, 'CORRUPT');
  assert.match(corruptView.explanation, /fail closed/i);
  assert.equal(/without blocking transitions/i.test(corruptView.explanation), false);

  // UI sources consume unified policy explanation, package identities, and plain chart labels
  const vulnSrc = readUiSource('components/VulnerabilityPolicyPanel.tsx');
  const mcpSrc = readUiSource('components/McpConsolePanel.tsx');
  const simSrc = readUiSource('components/SimulationPanel.tsx');
  const chartSrc = readUiSource('components/PrecisionExposureChart.tsx');
  assert.match(vulnSrc, /policyView\.explanation/);
  assert.match(vulnSrc, /packageIdentities/);
  assert.match(mcpSrc, /packageIdentities/);
  assert.match(simSrc, /Hold with stock reallocation/);
  assert.match(simSrc, /No backup \(0%\)/);
  assert.match(chartSrc, /No qualified backup source/);
  assert.equal(chartSrc.includes('Fallback mirror'), false);
  assert.equal(chartSrc.includes('Freeze deploys'), false);
  assert.equal(chartSrc.includes('Delay patch'), false);
});

test('Phase D audit: ReleasesWorkspace and BlastGraphCanvas preserve sorting, bulk cap, simulator modal, print brief, and hop labels', () => {
  const twelveIds = Array.from({ length: 12 }, (_, idx) => `lot-${idx + 1}`);
  const batch = selectVisibleBulkBatch(twelveIds);
  assert.equal(batch.selectedIds.length, 10);
  assert.equal(batch.capped, true);
  assert.deepEqual(selectVisibleBulkBatch(['lot-1', 'lot-2']), {
    selectedIds: ['lot-1', 'lot-2'],
    capped: false,
  });

  const releasesSrc = readUiSource('components/ReleasesWorkspace.tsx');
  const graphSrc = readUiSource('components/BlastGraphCanvas.tsx');
  const appSrc = readUiSource('App.tsx');

  assert.match(releasesSrc, /selectVisibleBulkBatch/);
  assert.match(releasesSrc, /toggleSort\('NAME'\)/);
  assert.match(releasesSrc, /toggleSort\('STATUS'\)/);
  assert.match(releasesSrc, /toggleSort\('SERVICES'\)/);
  assert.match(releasesSrc, /window\.print\(\)/);
  assert.match(releasesSrc, /Response simulator for/);
  assert.match(releasesSrc, /suitabilityScore/);
  assert.match(graphSrc, /Selected release/);
  assert.match(graphSrc, /Connected records/);
  assert.match(graphSrc, /Downstream & goals/);
  assert.equal(/TraceabilityMatrixPanel|TwgContextPanel/.test(appSrc), false);
});

test('Interactive Command Center: severity breakdown, health states, command palette, and Quick Actions wiring', () => {
  assert.deepEqual(
    RELEASE_HEALTH_STATES.map((s) => s.label),
    ['On hold', 'Needs review', 'Ready'],
  );

  const advisories = new Map<string, AdvisoryRecord>([
    [
      'adv-crit',
      {
        id: 'adv-crit',
        projectKey: 'KAN',
        advisoryKeySha256: 'sha-crit',
        sourceName: 'OSV',
        primaryId: 'CVE-2026-0001',
        sourceUrl: null,
        aliasesJson: null,
        primarySeverity: 'CRITICAL',
        cvssVersion: '3.1',
        cvssScore: 9.8,
        cvssVector: null,
        ratingsJson: null,
        cwesJson: null,
        summary: 'Critical issue',
        description: null,
        referencesJson: null,
        recommendationText: null,
        publishedAt: null,
        updatedAt: null,
        ingestedUpdatedAt: '2026-12-16T00:00:00.000Z',
      },
    ],
    [
      'adv-high',
      {
        id: 'adv-high',
        projectKey: 'KAN',
        advisoryKeySha256: 'sha-high',
        sourceName: 'OSV',
        primaryId: 'CVE-2026-0002',
        sourceUrl: null,
        aliasesJson: null,
        primarySeverity: 'HIGH',
        cvssVersion: '3.1',
        cvssScore: 7.5,
        cvssVector: null,
        ratingsJson: null,
        cwesJson: null,
        summary: 'High issue',
        description: null,
        referencesJson: null,
        recommendationText: null,
        publishedAt: null,
        updatedAt: null,
        ingestedUpdatedAt: '2026-12-16T00:00:00.000Z',
      },
    ],
  ]);

  const findings: PackageFindingRecord[] = [
    {
      id: 'f1',
      projectKey: 'KAN',
      lotId: 'lot-1',
      advisoryId: 'adv-crit',
      applicabilityStatus: 'AFFECTED',
      matchConfidence: 'EXACT_PURL_VERSION',
      evidenceSource: 'CYCLONEDX_VEX',
      analysisState: 'in_triage',
      analysisJustification: null,
      analysisDetail: null,
      affectedRangeRaw: '<4.19.0',
      fixedVersion: '4.19.0',
      fixProvenance: 'VERIFIED_ADVISORY_FIELD',
      recommendedUpgrade: null,
      sourceSbomId: 'sbom-1',
      createdBy: 'user-1',
      updatedBy: 'user-1',
      createdAt: '2026-12-16T00:00:00.000Z',
      updatedAt: '2026-12-16T00:00:00.000Z',
    },
    {
      id: 'f2',
      projectKey: 'KAN',
      lotId: 'lot-2',
      advisoryId: 'adv-high',
      applicabilityStatus: 'FIXED',
      matchConfidence: 'EXACT_PURL_VERSION',
      evidenceSource: 'CYCLONEDX_VEX',
      analysisState: 'resolved',
      analysisJustification: null,
      analysisDetail: null,
      affectedRangeRaw: '<1.2.0',
      fixedVersion: '1.2.0',
      fixProvenance: 'VERIFIED_ADVISORY_FIELD',
      recommendedUpgrade: null,
      sourceSbomId: 'sbom-1',
      createdBy: 'user-1',
      updatedBy: 'user-1',
      createdAt: '2026-12-16T00:00:00.000Z',
      updatedAt: '2026-12-16T00:00:00.000Z',
    },
  ];

  const breakdown = computeSeverityBreakdown(findings, advisories);
  assert.equal(breakdown.total, 2);
  assert.equal(breakdown.openCount, 1);
  assert.equal(breakdown.affectedCount, 1);
  assert.equal(breakdown.buckets.find((b) => b.severity === 'CRITICAL')?.count, 1);
  assert.equal(breakdown.buckets.find((b) => b.severity === 'CRITICAL')?.pct, 50);
  assert.equal(breakdown.buckets.find((b) => b.severity === 'HIGH')?.fixedCount, 1);
  assert.equal(computeSeverityBreakdown([], advisories).total, 0);

  const items = buildCommandPaletteItems({
    lots: [
      {
        id: 'lot-1',
        supplierId: 'sup-1',
        partNumber: 'express',
        partName: 'Express',
        lotCode: 'CDX-EXPRESS',
        firmwareVersion: '4.18.2',
        status: 'QUARANTINED',
        unitCount: 100,
        unitCostUsd: 1,
      },
    ],
    packageIdentities: [
      {
        lotId: 'lot-1',
        projectKey: 'KAN',
        identityKind: 'PURL',
        artifactKeySha256: 'abc123',
        canonicalArtifactIdentity: 'pkg:npm/express@4.18.2',
        canonicalPurl: 'pkg:npm/express@4.18.2',
        rawPurl: 'pkg:npm/express@4.18.2',
        ecosystem: 'npm',
        namespace: null,
        packageName: 'express',
        versionString: '4.18.2',
        registryOrigin: 'registry.npmjs.org',
        registryTrust: 'VERIFIED_PUBLIC',
        digestAlg: null,
        digestHex: null,
        qualifiersJson: null,
        registryAlias: null,
      },
    ],
    advisories: [...advisories.values()],
    findings,
    activeLotId: 'lot-1',
    activeLotLabel: 'Express 4.18.2',
    projectKey: 'GLOBAL',
    hasBlast: true,
  });

  const jiraAction = items.find((i) => i.actionId === 'CREATE_JIRA_TASK');
  assert.equal(jiraAction?.disabled, true);
  assert.equal(filterCommandPaletteItems(items, 'CVE-2026-0001').length, 1);
  assert.ok(filterCommandPaletteItems(items, 'express').length >= 2);

  const releasesSrc = readUiSource('components/ReleasesWorkspace.tsx');
  const secSrc = readUiSource('components/SecurityOverviewBar.tsx');
  const vulnSrc = readUiSource('components/VulnerabilityPolicyPanel.tsx');
  const paletteSrc = readUiSource('components/CommandPaletteModal.tsx');
  assert.match(releasesSrc, /RELEASE_HEALTH_STATES/);
  assert.match(releasesSrc, /Quick Actions/);
  assert.match(releasesSrc, /Creating tasks\.\.\./);
  assert.match(releasesSrc, /Selected node/);
  assert.match(secSrc, /Security Overview/);
  assert.match(secSrc, /computeSeverityBreakdown/);
  assert.match(vulnSrc, /SecurityOverviewBar/);
  assert.match(vulnSrc, /focusedFindingId/);
  assert.match(paletteSrc, /role="listbox"/);
});

test('Wave 7.7 UX polish: mutex task lock, palette Esc/confirmation, clear severity, and aligned status labels', () => {
  assert.equal(formatHealthBadgeLabel('QUARANTINED'), 'On hold');
  assert.equal(formatHealthBadgeLabel('AT_RISK'), 'Needs review');
  assert.equal(formatHealthBadgeLabel('CLEARED'), 'Ready');

  const appSrc = readUiSource('App.tsx');
  const releasesSrc = readUiSource('components/ReleasesWorkspace.tsx');
  const paletteSrc = readUiSource('components/CommandPaletteModal.tsx');
  const vulnSrc = readUiSource('components/VulnerabilityPolicyPanel.tsx');

  assert.match(appSrc, /spawnTasksInFlightRef/);
  assert.match(appSrc, /externalConfirmTaskTrigger/);
  assert.match(releasesSrc, /taskSpawnLockRef/);
  assert.match(releasesSrc, /commandPaletteOpen/);
  assert.match(releasesSrc, /formatStatusLozengeLabel/);
  assert.match(paletteSrc, /rt-palette-esc-btn/);
  assert.match(paletteSrc, /stopPropagation\(\)/);
  assert.match(vulnSrc, /autoFilterTokenRef/);
});

test('Atlassian UI refactor: strips raw IDs/accountIds from primary UI, splits package parts, and avoids duplicate primary CTAs', () => {
  const parts = formatPackageParts(
    {
      lotCode: 'CDX-EXPRESS-D628327CF1AB',
      partNumber: 'express',
      partName: 'npm:express@4.18.2',
      firmwareVersion: '4.18.2',
    },
    {
      ecosystem: 'npm',
      namespace: null,
      packageName: 'express',
      versionString: '4.18.2',
    },
  );
  assert.deepEqual(parts, { baseName: 'Express', version: '4.18.2', ecosystem: 'npm' });

  const actorMap = buildActorNameMap({
    rankedSmes: [{ accountId: '712020:61e1d95d-9990-401e-bc47-450d1d10600c', displayName: 'Alex Rivera' }],
    artifacts: [],
  });
  assert.equal(resolveActorDisplay('712020:61e1d95d-9990-401e-bc47-450d1d10600c', actorMap).displayName, 'Alex Rivera');
  assert.equal(resolveActorDisplay('712020:unknown-uuid-1234', actorMap).displayName, 'Jira User');
  assert.equal(resolveActorDisplay('WEBHOOK', actorMap, 'CycloneDX webhook ingested').displayName, 'System (Webhook)');
  assert.equal(resolveActorDisplay('SYSTEM', actorMap).displayName, 'System');

  const cleanDetail = sanitizeAuditDetailText(
    'Linked Jira issue KAN-9 to lot-kan-94f18e374d1dc0e9897f (CDX-EXPRESS-D628327CF1AB)',
    [
      {
        id: 'lot-kan-94f18e374d1dc0e9897f',
        lotCode: 'CDX-EXPRESS-D628327CF1AB',
        partNumber: 'express',
        partName: 'npm:express@4.18.2',
        firmwareVersion: '4.18.2',
      },
    ],
    new Map(),
  );
  assert.equal(cleanDetail.includes('lot-kan-'), false);
  assert.equal(cleanDetail.includes('CDX-EXPRESS-'), false);
  assert.match(cleanDetail, /Express 4\.18\.2/);

  const filename = formatSbomFilename(
    { id: 'sbom-kan-123456', specVersion: '1.5', bomVersion: 1 },
    [
      { sbomId: 'sbom-kan-123456', lotId: 'l1' },
      { sbomId: 'sbom-kan-123456', lotId: 'l2' },
    ],
    new Map([
      ['l1', { lotCode: 'C1', partNumber: 'express', partName: 'express', firmwareVersion: '4.18.2' }],
      ['l2', { lotCode: 'C2', partNumber: 'lodash', partName: 'lodash', firmwareVersion: '4.17.21' }],
    ]),
  );
  assert.equal(filename, 'sbom-express-lodash.json');

  // Verify no duplicate primary CTA buttons appear across views
  const appSrc = readUiSource('App.tsx');
  const releasesSrc = readUiSource('components/ReleasesWorkspace.tsx');
  const vulnSrc = readUiSource('components/VulnerabilityPolicyPanel.tsx');
  const mcpSrc = readUiSource('components/McpConsolePanel.tsx');
  const sbomSrc = readUiSource('components/SbomImportModal.tsx');
  const issueSrc = readUiSource('components/JiraIssuePanel.tsx');
  assert.equal((vulnSrc.match(/rt-btn-primary/g) ?? []).length, 1); // Only Save decision inside inline triage editor
  assert.equal((mcpSrc.match(/rt-btn-primary/g) ?? []).length, 1); // Only Run Local Preview inside collapsed drawer
  assert.match(appSrc, /\+ Import SBOM/);
  assert.match(appSrc, /\+ Upload package file/);
  assert.match(appSrc, /durationMs: 5000/);
  assert.match(appSrc, /actionLabel: 'Undo'/);
  assert.match(releasesSrc, /No releases tracked yet/);
  assert.match(releasesSrc, /Download sample SBOM/);
  assert.match(releasesSrc, /rt-inline-owner-btn/);
  assert.match(releasesSrc, /rt-skeleton-table-row/);
  assert.match(vulnSrc, /Suggested action/);
  assert.match(sbomSrc, /Invalid file: expected valid JSON\./);
  assert.match(sbomSrc, /Unsupported format: expected CycloneDX 1\.4–1\.6 JSON\./);
  assert.match(sbomSrc, /No packages found in this SBOM file\./);
  assert.match(issueSrc, /Remove hold/);
  assert.match(issueSrc, /Put on hold/);

  // Command palette z-index, focus restoration, trigger consumption, single vs 3-step tasks, and audit linking
  const paletteSrc = readUiSource('components/CommandPaletteModal.tsx');
  const secSrc = readUiSource('components/SecurityOverviewBar.tsx');
  const stylesSrc = fs.readFileSync(path.resolve(__dirname, '../../static/ui/src/styles.css'), 'utf8');
  assert.match(stylesSrc, /\.rt-palette-backdrop\s*\{[\s\S]*z-index:\s*300/);
  assert.ok(appSrc.indexOf('<ReleasesWorkspace') < appSrc.indexOf('<CommandPaletteModal'));
  assert.match(paletteSrc, /previousFocusRef/);
  assert.match(appSrc, /onConsumeExternalTriggers/);
  assert.match(releasesSrc, /onConsumeExternalTriggers/);
  assert.match(releasesSrc, /Create Jira task \(1\)/);
  assert.match(releasesSrc, /Confirm &amp; create 3 tasks/);
  assert.match(secSrc, /<span className="rt-sev-name">All<\/span>/);
  assert.match(mcpSrc, /detailLower\.includes/);
});
