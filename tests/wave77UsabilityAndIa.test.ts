import test, { mock } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import api from '@forge/api';
import { kvs } from '@forge/kvs';
import { AdvisoryRecord, BlastRadiusResult, PackageFindingRecord } from '../src/domain/types';
import {
  evaluateProjectWorkflowGateEvidence,
  isFreshProjectWorkflowGateVerified,
} from '../src/handlers/uiResolver';
import { getSbomWebhookConfig, peekSbomWebhookConfig } from '../src/handlers/webhookIngest';
import { inspectJiraWorkflowReadiness } from '../src/services/atlassianSync';
import {
  buildCommandPaletteItems,
  buildCreateReleaseSubmission,
  deriveDefaultReleaseCode,
  deriveJiraIntegrationStatuses,
  deriveWebhookIntegrationStatus,
  filterCommandPaletteItems,
  formatHealthBadgeLabel,
  formatIdentityKindLabel,
  formatLinkedJiraOverflow,
  formatReadinessStepLabel,
  formatSyncChipLabel,
  formatTrackedDeployments,
  getContextualHoldAction,
  getNavItemMeta,
  getScopedLinkedJiraIssues,
  isStackedMasterDetailViewport,
  ISSUE_PANEL_GATE_SCOPE_NOTE,
  MCP_LOCAL_PREVIEW_NOTE,
  normalizeTabParam,
  parseAssignedOwnerFromAuditDetail,
  PRIMARY_WORKSPACES,
  RELEASE_HEALTH_STATES,
  resolveOwnerAssignmentState,
  resolveReleaseSubView,
  resolveReleaseVerdict,
  resolveWorkspaceForTab,
  WORKSPACE_NAV_GROUP_LABELS,
  WORKSPACE_NAV_ITEMS,
} from '../static/ui/src/utils/navigationModel';
import {
  buildSampleCycloneDxSbomJson,
  inspectClientCycloneDxSummary,
  MAX_SBOM_UPLOAD_BYTES,
  SAMPLE_SBOM_FILENAME,
  validateClientCycloneDxJson,
} from '../static/ui/src/utils/sbomImport';
import {
  describeScenarioPlainOutcome,
  simulateReleaseGateEvaluation,
} from '../static/ui/src/utils/gateSimulation';
import {
  computeSeverityBreakdown,
  filterAndPaginateFindings,
  havePolicyDraftChanges,
  resolvePolicyViewState,
  validatePolicyDraft,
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
import {
  buildIssueGateNarrative,
  classifyIssuePanelError,
  resolveIssueGatePresentation,
  resolveLinkedLotsForIssue,
  selectVisibleBulkBatch,
} from '../static/ui/src/utils/issueGateDisplay';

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
  const sbomHelperSrc = readUiSource('utils/sbomImport.ts');
  const issueSrc = readUiSource('components/JiraIssuePanel.tsx');
  assert.equal((vulnSrc.match(/rt-btn-primary/g) ?? []).length, 1); // Only Save decision inside inline triage editor
  assert.equal((mcpSrc.match(/rt-btn-primary/g) ?? []).length, 1); // Only Run Local Preview inside collapsed drawer
  assert.match(appSrc, /\+ Import SBOM/);
  assert.equal(appSrc.includes('+ Upload package file'), false);
  assert.match(appSrc, /durationMs: 5000/);
  assert.match(appSrc, /actionLabel: 'Undo'/);
  assert.match(releasesSrc, /No releases tracked yet/);
  assert.match(releasesSrc, /Download sample SBOM/);
  assert.match(releasesSrc, /rt-inline-owner-btn/);
  assert.match(releasesSrc, /rt-skeleton-table-row/);
  assert.match(vulnSrc, /Suggested action/);
  assert.match(sbomHelperSrc, /Invalid file: expected valid JSON\./);
  assert.match(sbomHelperSrc, /Unsupported format: expected CycloneDX 1\.4–1\.6 JSON\./);
  assert.match(sbomHelperSrc, /No packages found in this SBOM file\./);
  assert.match(sbomSrc, /Download sample SBOM/);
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

test('Wave 1 P0-1: linked Jira overflow, inspector linkage row, and unlinked owner assignment guidance', () => {
  // 0 linked issues -> primary null, extraCount 0
  assert.deepEqual(formatLinkedJiraOverflow([]), {
    primary: null,
    extraCount: 0,
    allIssues: [],
  });

  // 1 linked issue -> primary KAN-9, extraCount 0
  const oneIssue = [{ externalKey: 'KAN-9', title: 'Gate check', status: 'In Review' }];
  assert.deepEqual(formatLinkedJiraOverflow(oneIssue), {
    primary: oneIssue[0],
    extraCount: 0,
    allIssues: oneIssue,
  });

  // Multiple linked issues (scoped via getScopedLinkedJiraIssues) -> primary first + exact +N overflow
  const scopedMultiple = getScopedLinkedJiraIssues({
    lotId: 'lot-express',
    lotCode: 'CDX-EXPRESS',
    edges: [
      { sourceId: 'lot-express', targetId: 'art-9', relation: 'TRACKED_IN_JIRA' },
      { sourceId: 'lot-express', targetId: 'art-10', relation: 'TRACKED_IN_JIRA' },
      { sourceId: 'lot-express', targetId: 'art-11', relation: 'TRACKED_IN_JIRA' },
      { sourceId: 'lot-express', targetId: 'art-12', relation: 'TRACKED_IN_JIRA' },
      { sourceId: 'lot-other', targetId: 'art-other', relation: 'TRACKED_IN_JIRA' },
    ],
    artifacts: [
      { id: 'art-9', kind: 'JIRA_ISSUE', externalKey: 'KAN-9', title: 'Gate check', ownerName: 'divyans_baserra' },
      { id: 'art-10', kind: 'JIRA_ISSUE', externalKey: 'KAN-10', title: 'Review hold' },
      { id: 'art-11', kind: 'JIRA_ISSUE', externalKey: 'KAN-11', title: 'Audit advisories' },
      { id: 'art-12', kind: 'JIRA_ISSUE', externalKey: 'KAN-12', title: 'Pick safe version' },
      { id: 'art-other', kind: 'JIRA_ISSUE', externalKey: 'KAN-99', title: 'Unrelated release issue' },
    ],
  });
  const overflow = formatLinkedJiraOverflow(scopedMultiple);
  assert.equal(overflow.primary?.externalKey, 'KAN-9');
  assert.equal(overflow.extraCount, 3);
  assert.deepEqual(
    overflow.allIssues.map((i) => i.externalKey),
    ['KAN-9', 'KAN-10', 'KAN-11', 'KAN-12'],
  );

  // Owner assignment states for unlinked, linked with assignees, and linked without assignees
  assert.deepEqual(resolveOwnerAssignmentState({ linkedIssueCount: 0, rankedSmesCount: 3 }), {
    hasLinkedIssues: false,
    canAssign: false,
    unavailableReason: 'Link or create a Jira issue first so RecallTwin can assign an owner in Jira.',
  });
  assert.deepEqual(resolveOwnerAssignmentState({ linkedIssueCount: 2, rankedSmesCount: 3 }), {
    hasLinkedIssues: true,
    canAssign: true,
    unavailableReason: null,
  });
  assert.equal(
    resolveOwnerAssignmentState({ linkedIssueCount: 1, rankedSmesCount: 0 }).canAssign,
    false,
  );
  assert.equal(
    resolveOwnerAssignmentState({ linkedIssueCount: 1, rankedSmesCount: 0 }).hasLinkedIssues,
    true,
  );

  // ReleasesWorkspace wiring preserves table/inspector contracts and connects linking + assignment controls
  const releasesSrc = readUiSource('components/ReleasesWorkspace.tsx');
  assert.match(releasesSrc, /<th scope="col">Linked Jira issue<\/th>/);
  assert.match(releasesSrc, /\+\{linkedSummary\.extraCount\}/);
  assert.match(releasesSrc, /<span className="rt-meta-label">Linked Jira issues<\/span>/);
  assert.match(releasesSrc, /None linked/);
  assert.match(releasesSrc, /\+ Link Jira issue/);
  assert.match(releasesSrc, /onClick=\{\(\) => void onOpenSafeUrl\(`\/browse\/\$\{iss\.externalKey\}`\)\}/);
  assert.match(releasesSrc, /openLinkingWorkflow/);
  assert.match(releasesSrc, /<span className="rt-meta-label">Owner<\/span>/);
  assert.match(releasesSrc, /ownerAssignmentState\.unavailableReason/);
  assert.match(releasesSrc, /Create Jira task/);
  assert.match(releasesSrc, /onLinkIssue\(currentLot\.id, iss\.key\)/);
  assert.match(releasesSrc, /onAssignSme\(sme\.accountId, sme\.displayName, sme\.rationale, activeIssue\.externalKey\)/);
});

test('Wave 1 P0-1 polish: >=24px/28px issue targets, stacked +N scroll/focus, keyboard reachability, and 1120px quick-action wrap', () => {
  assert.equal(isStackedMasterDetailViewport(1440), false);
  assert.equal(isStackedMasterDetailViewport(1120), false);
  assert.equal(isStackedMasterDetailViewport(1080), true);
  assert.equal(isStackedMasterDetailViewport(768), true);
  assert.equal(isStackedMasterDetailViewport(390), true);

  const releasesSrc = readUiSource('components/ReleasesWorkspace.tsx');
  const stylesSrc = fs.readFileSync(path.resolve(__dirname, '../../static/ui/src/styles.css'), 'utf8');

  assert.match(releasesSrc, /handleRevealAllLinkedIssues/);
  assert.match(releasesSrc, /linkedIssuesRowRef/);
  assert.match(releasesSrc, /focusLinkedIssuesRef/);
  assert.match(releasesSrc, /rt-badge rt-badge-INFO rt-badge-action/);
  assert.match(releasesSrc, /rt-badge rt-badge-NEUTRAL rt-badge-action/);
  assert.match(releasesSrc, /aria-label=\{`Open Jira issue \$\{primaryIssue\.externalKey\}`\}/);

  assert.match(stylesSrc, /\.rt-badge-action\s*\{[\s\S]*min-width:\s*24px;[\s\S]*min-height:\s*24px;/);
  assert.match(stylesSrc, /\.rt-badge-action:focus-visible/);
  assert.match(stylesSrc, /@media \(max-width:\s*768px\)[\s\S]*\.rt-badge-action\s*\{[\s\S]*min-width:\s*28px;[\s\S]*min-height:\s*28px;/);
  assert.match(stylesSrc, /\.rt-quick-action-copy\s*\{[\s\S]*overflow-wrap:\s*normal;[\s\S]*word-break:\s*normal;/);
});

test('Wave 1 P0-2: simplified Add release form validates minimal, advanced, and invalid numeric inputs safely', () => {
  assert.equal(deriveDefaultReleaseCode('@acme/auth-jwt', '4.2.1'), 'REL-ACME-AUTH-JWT-4.2.1');
  assert.equal(/^[A-Za-z0-9_.:-]{1,48}$/.test(deriveDefaultReleaseCode('express', '4.18.2')), true);

  // 1. Minimal default input succeeds without invented business numbers beyond standard 1 / $1 sentinel
  const minimal = buildCreateReleaseSubmission(
    {
      packageName: 'express',
      version: '4.18.2',
      status: 'AT_RISK',
      issueKey: 'kan-9',
      autoCreateIssue: false,
      useNewSupplier: false,
      supplierId: 'sup-npm',
      useNewAssembly: false,
    },
    { hasExistingSuppliers: true },
  );
  assert.equal(minimal.ok, true);
  if (minimal.ok) {
    assert.equal(minimal.payload.partNumber, 'express');
    assert.equal(minimal.payload.partName, 'express');
    assert.equal(minimal.payload.firmwareVersion, '4.18.2');
    assert.equal(minimal.payload.lotCode, 'REL-EXPRESS-4.18.2');
    assert.equal(minimal.payload.status, 'AT_RISK');
    assert.equal(minimal.payload.issueKey, 'KAN-9');
    assert.equal(minimal.payload.autoCreateCapa, false);
    assert.equal(minimal.payload.unitCount, 1);
    assert.equal(minimal.payload.unitCostUsd, 1);
    assert.equal(minimal.payload.supplierId, 'sup-npm');
    assert.equal(minimal.payload.assemblyId, undefined);
  }

  // 2. Empty project (0 suppliers) uses safe explicit source fallback and keeps optional service unset
  const emptyProject = buildCreateReleaseSubmission(
    {
      packageName: 'lodash',
      version: '4.17.21',
      status: 'CLEARED',
      useNewSupplier: false,
      useNewAssembly: false,
    },
    { hasExistingSuppliers: false },
  );
  assert.equal(emptyProject.ok, true);
  if (emptyProject.ok) {
    assert.equal(emptyProject.payload.newSupplierName, 'Manual package entry');
    assert.equal(emptyProject.payload.newAssemblyName, undefined);
  }

  // 3. Full advanced values pass cleanly
  const advanced = buildCreateReleaseSubmission(
    {
      packageName: '@core/rate-limiter',
      version: '2.1.0',
      status: 'QUARANTINED',
      releaseCode: 'REL-CUSTOM-210',
      displayName: 'Core Rate Limiter',
      purl: 'pkg:npm/%40core/rate-limiter@2.1.0',
      unitCount: '250',
      unitCostUsd: '45.5',
      useNewSupplier: true,
      newSupplierName: 'Internal Mirror',
      newSupplierRegion: 'eu-west-1',
      useNewAssembly: true,
      newAssemblyName: 'Checkout API',
      newAssemblyStandard: 'SOC2_TYPE_II',
      newAssemblySlaPerDay: '15000',
      qaNote: 'Pinned during security review',
    },
    { hasExistingSuppliers: true },
  );
  assert.equal(advanced.ok, true);
  if (advanced.ok) {
    assert.equal(advanced.payload.lotCode, 'REL-CUSTOM-210');
    assert.equal(advanced.payload.partName, 'Core Rate Limiter');
    assert.equal(advanced.payload.purl, 'pkg:npm/%40core/rate-limiter@2.1.0');
    assert.equal(advanced.payload.unitCount, 250);
    assert.equal(advanced.payload.unitCostUsd, 45.5);
    assert.equal(advanced.payload.newSupplierName, 'Internal Mirror');
    assert.equal(advanced.payload.newSupplierRegion, 'eu-west-1');
    assert.equal(advanced.payload.newAssemblyName, 'Checkout API');
    assert.equal(advanced.payload.newAssemblyStandard, 'SOC2_TYPE_II');
    assert.equal(advanced.payload.newAssemblySlaPerDay, 15000);
  }

  // 4. Invalid numeric values and missing required values fail closed and revealAdvanced when needed
  const zeroUnits = buildCreateReleaseSubmission(
    {
      packageName: 'express',
      status: 'AT_RISK',
      unitCount: '0',
      unitCostUsd: '10',
      useNewSupplier: false,
      useNewAssembly: false,
    },
    { hasExistingSuppliers: true },
  );
  assert.equal(zeroUnits.ok, false);
  if (!zeroUnits.ok) {
    assert.equal(zeroUnits.revealAdvanced, true);
  }

  const fractionalUnits = buildCreateReleaseSubmission(
    {
      packageName: 'express',
      status: 'AT_RISK',
      unitCount: '2.5',
      unitCostUsd: '10',
      useNewSupplier: false,
      useNewAssembly: false,
    },
    { hasExistingSuppliers: true },
  );
  assert.equal(fractionalUnits.ok, false);

  const negativeCost = buildCreateReleaseSubmission(
    {
      packageName: 'express',
      status: 'AT_RISK',
      unitCount: '10',
      unitCostUsd: '-5',
      useNewSupplier: false,
      useNewAssembly: false,
    },
    { hasExistingSuppliers: true },
  );
  assert.equal(negativeCost.ok, false);

  const missingSlaForNewService = buildCreateReleaseSubmission(
    {
      packageName: 'express',
      status: 'AT_RISK',
      useNewSupplier: false,
      useNewAssembly: true,
      newAssemblyName: 'New Service',
      newAssemblySlaPerDay: '0',
    },
    { hasExistingSuppliers: true },
  );
  assert.equal(missingSlaForNewService.ok, false);
  if (!missingSlaForNewService.ok) {
    assert.equal(missingSlaForNewService.revealAdvanced, true);
  }

  const badIssue = buildCreateReleaseSubmission(
    {
      packageName: 'express',
      status: 'AT_RISK',
      issueKey: 'not-valid',
      useNewSupplier: false,
      useNewAssembly: false,
    },
    { hasExistingSuppliers: true },
  );
  assert.equal(badIssue.ok, false);
  if (!badIssue.ok) {
    assert.equal(badIssue.revealAdvanced, false);
  }

  // 5. Modal source keeps default form minimal and Advanced impact & compliance fields collapsed by default
  const modalSrc = readUiSource('components/LotManagerModal.tsx');
  assert.match(modalSrc, /const \[showAdvanced, setShowAdvanced\] = useState\(false\)/);
  assert.match(modalSrc, /Advanced impact &amp; compliance fields/);
  assert.match(modalSrc, /aria-expanded=\{showAdvanced\}/);
  assert.match(modalSrc, /Package name \*/);
  assert.match(modalSrc, /Linked Jira issue \(optional\)/);
});

test('Wave 2 P0-3: truthful Jira Issue Panel vs workflow blocking, webhook states, discoverability, and dev/demo isolation', async (t) => {
  // 1. Jira integration status: team-managed project never claims workflow blocking active
  const teamManaged = deriveJiraIntegrationStatuses({
    projectKey: 'KAN',
    workflowGateStatus: {
      validatorKey: 'recalltwin-release-gate',
      projectAccessible: true,
      statusCount: 3,
      projectStyle: 'team-managed',
      verifiedRuntimeCheck: false,
    },
    artifacts: [
      { id: 'art-1', kind: 'JIRA_ISSUE', externalKey: 'KAN-9', title: 'Gate check', url: '/browse/KAN-9' },
    ],
    auditEvents: [],
  });
  assert.equal(teamManaged.issuePanel.connected, true);
  assert.equal(teamManaged.issuePanel.badgeLabel, 'Connected');
  assert.equal(teamManaged.issuePanel.linkedIssueCount, 1);
  assert.match(teamManaged.issuePanel.summary, /Does not block transitions/);
  assert.equal(teamManaged.workflowBlocking.active, false);
  assert.equal(teamManaged.workflowBlocking.badgeLabel, 'Not active');
  assert.match(teamManaged.workflowBlocking.summary, /Team-managed Jira projects/i);
  assert.match(teamManaged.workflowBlocking.limitationNote ?? '', /advisory in the Jira Issue Panel/i);

  // 2. Company-managed project without runtime validator evidence stays unverified
  const companyUnverified = deriveJiraIntegrationStatuses({
    projectKey: 'SEC',
    workflowGateStatus: {
      validatorKey: 'recalltwin-release-gate',
      projectAccessible: true,
      statusCount: 5,
      projectStyle: 'company-managed',
      verifiedRuntimeCheck: false,
    },
  });
  assert.equal(companyUnverified.issuePanel.connected, true);
  assert.equal(companyUnverified.workflowBlocking.active, false);
  assert.equal(companyUnverified.workflowBlocking.badgeLabel, 'Not verified');
  assert.match(companyUnverified.workflowBlocking.limitationNote ?? '', /Project Settings -> Workflows/);

  // 3. Active workflow blocking only when authoritative, recent, non-invalidated runtime check confirms it
  const fixedNowMs = Date.parse('2026-12-17T20:00:00.000Z');
  const runtimeVerified = deriveJiraIntegrationStatuses({
    projectKey: 'SEC',
    nowMs: fixedNowMs,
    workflowGateStatus: {
      validatorKey: 'recalltwin-release-gate',
      projectAccessible: true,
      statusCount: 5,
      projectStyle: 'company-managed',
      verifiedRuntimeCheck: true,
    },
    auditEvents: [
      {
        id: 'evt-gate-1',
        lot_id: 'lot-1',
        actor_account_id: 'jira-workflow-gate',
        action_type: 'WORKFLOW_GATE_BLOCKED',
        detail: 'Blocked Jira transition on SEC-12 (REL-1)',
        created_at: '2026-12-17T18:00:00.000Z',
      },
    ],
  });
  assert.equal(runtimeVerified.workflowBlocking.active, true);
  assert.equal(runtimeVerified.workflowBlocking.badgeLabel, 'Active');
  assert.equal(runtimeVerified.workflowBlocking.lastVerifiedAt, '2026-12-17T18:00:00.000Z');

  // 4. CI/CD webhook states: loading, error, not configured, setup ready, pending deploy, configured, verified
  assert.equal(
    deriveWebhookIntegrationStatus({ projectKey: 'KAN', webhookInfo: null, loading: true }).badgeLabel,
    'Checking',
  );
  assert.equal(
    deriveWebhookIntegrationStatus({ projectKey: 'KAN', webhookInfo: null, loadError: 'Failed' }).badgeLabel,
    'Unavailable',
  );
  assert.equal(
    deriveWebhookIntegrationStatus({
      projectKey: 'KAN',
      webhookInfo: { url: null, configured: false, tokenPreview: 'Not configured' },
    }).badgeLabel,
    'Not configured',
  );
  const setupReady = deriveWebhookIntegrationStatus({
    projectKey: 'KAN',
    webhookInfo: { url: 'https://example.atlassian.net/x1/hook', configured: false, tokenPreview: 'Not configured' },
  });
  assert.equal(setupReady.state, 'SETUP_REQUIRED');
  assert.equal(setupReady.badgeLabel, 'Setup ready');

  const configuredOnly = deriveWebhookIntegrationStatus({
    projectKey: 'KAN',
    webhookInfo: {
      url: 'https://example.atlassian.net/x1/hook',
      configured: true,
      configuredAt: '2026-12-17T10:00:00.000Z',
      tokenPreview: 'KAN.ab...cd',
    },
    auditEvents: [],
    sbomDocuments: [],
    nowMs: fixedNowMs,
  });
  assert.equal(configuredOnly.state, 'CONFIGURED');
  assert.equal(configuredOnly.badgeLabel, 'Configured');

  const verifiedWebhook = deriveWebhookIntegrationStatus({
    projectKey: 'KAN',
    nowMs: fixedNowMs,
    webhookInfo: {
      url: 'https://example.atlassian.net/x1/hook',
      configured: true,
      configuredAt: '2026-12-17T10:00:00.000Z',
      tokenPreview: 'KAN.ab...cd',
    },
    auditEvents: [
      {
        id: 'evt-wh-1',
        lot_id: 'lot-1',
        actor_account_id: 'ci-sbom-webhook',
        action_type: 'SBOM_INGESTED',
        detail: 'Webhook ingest',
        created_at: '2026-12-17T19:00:00.000Z',
      },
    ],
  });
  assert.equal(verifiedWebhook.state, 'VERIFIED');
  assert.equal(verifiedWebhook.badgeLabel, 'Active');
  assert.equal(verifiedWebhook.lastVerifiedAt, '2026-12-17T19:00:00.000Z');

  // 5. inspectJiraWorkflowReadiness detects team-managed vs company-managed vs unknown safely
  const mockAsUser = mock.method(api, 'asUser', () => ({
    requestJira: async (routeObj: { value?: string }) => {
      const p = String(routeObj?.value ?? routeObj ?? '');
      if (p.endsWith('/KAN/statuses')) {
        return { ok: true, status: 200, json: async () => [{ statuses: [{ name: 'To Do' }, { name: 'Done' }] }] };
      }
      if (p.endsWith('/KAN')) {
        return { ok: true, status: 200, json: async () => ({ key: 'KAN', style: 'next-gen', simplified: true }) };
      }
      if (p.endsWith('/ENT/statuses')) {
        return { ok: true, status: 200, json: async () => [{ statuses: [{ name: 'Open' }] }] };
      }
      if (p.endsWith('/ENT')) {
        return { ok: true, status: 200, json: async () => ({ key: 'ENT', style: 'classic', simplified: false }) };
      }
      return { ok: false, status: 404, json: async () => ({}) };
    },
  }));
  t.after(() => mockAsUser.mock.restore());

  const kanMeta = await inspectJiraWorkflowReadiness('KAN');
  assert.deepEqual(kanMeta, { projectAccessible: true, statusCount: 2, projectStyle: 'team-managed' });
  const entMeta = await inspectJiraWorkflowReadiness('ENT');
  assert.deepEqual(entMeta, { projectAccessible: true, statusCount: 1, projectStyle: 'company-managed' });
  const missingMeta = await inspectJiraWorkflowReadiness('NOPE');
  assert.deepEqual(missingMeta, { projectAccessible: false, statusCount: 0, projectStyle: 'unknown' });

  // 6. UI contracts: no hardcoded Active/enabled integration strings, configure scroll/focus, separate Dev/Demo card
  const mcpSrc = readUiSource('components/McpConsolePanel.tsx');
  const appSrc = readUiSource('App.tsx');
  const vulnSrc = readUiSource('components/VulnerabilityPolicyPanel.tsx');
  assert.equal(mcpSrc.includes('Automated release gates enabled.'), false);
  assert.equal(mcpSrc.includes('webhook active for automated package scans'), false);
  assert.match(mcpSrc, /aria-controls="rt-integrations-card"/);
  assert.match(mcpSrc, /scrollIntoView/);
  assert.match(mcpSrc, /Jira Issue Panel/);
  assert.match(mcpSrc, /Automated workflow blocking/);
  assert.match(mcpSrc, /Developer &amp; demo tools/);
  assert.match(mcpSrc, /Confirm Demo Reset/);
  assert.match(appSrc, /workflowGateStatus=\{state\.workflowGateStatus\}/);
  assert.match(vulnSrc, /deriveJiraIntegrationStatuses/);
});

test('Wave 2 P0-3 hardening: rejects stale, invalidated, cross-project, or team-managed evidence', async (t) => {
  const nowMs = Date.parse('2026-12-18T00:00:00.000Z');

  // 1. Stale webhook delivery (> 14 days old) never yields Active even with URL & secret
  const staleWebhook = deriveWebhookIntegrationStatus({
    projectKey: 'KAN',
    nowMs,
    webhookInfo: {
      url: 'https://example.atlassian.net/x1/hook',
      configured: true,
      configuredAt: '2026-11-01T00:00:00.000Z',
      tokenPreview: 'KAN.ab...cd',
    },
    auditEvents: [
      {
        id: 'evt-wh-old',
        lot_id: 'lot-kan-1',
        actor_account_id: 'ci-sbom-webhook',
        action_type: 'SBOM_INGESTED',
        detail: 'Historical ingest',
        created_at: '2026-11-20T00:00:00.000Z',
      },
    ],
  });
  assert.equal(staleWebhook.state, 'CONFIGURED');
  assert.equal(staleWebhook.badgeLabel, 'Configured');
  assert.match(staleWebhook.summary, /older than 14 days/i);

  // 2. Webhook delivery before secret rotation or configuredAt is invalidated (even if audit array is unsorted)
  const rotatedWebhook = deriveWebhookIntegrationStatus({
    projectKey: 'KAN',
    nowMs,
    webhookInfo: {
      url: 'https://example.atlassian.net/x1/hook',
      configured: true,
      configuredAt: '2026-12-17T18:00:00.000Z',
      tokenPreview: 'KAN.new...zz',
    },
    auditEvents: [
      {
        id: 'evt-wh-prev',
        lot_id: 'lot-kan-1',
        actor_account_id: 'ci-sbom-webhook',
        action_type: 'SBOM_INGESTED',
        detail: 'Delivered under old token',
        created_at: '2026-12-17T15:00:00.000Z',
      },
      {
        id: 'evt-rot-1',
        lot_id: 'KAN',
        actor_account_id: 'user-1',
        action_type: 'WEBHOOK_SECRET_ROTATED',
        detail: 'Rotated token',
        created_at: '2026-12-17T18:00:00.000Z',
      },
    ],
  });
  assert.equal(rotatedWebhook.state, 'CONFIGURED');
  assert.equal(rotatedWebhook.badgeLabel, 'Configured');
  assert.match(rotatedWebhook.summary, /predates the current secret/i);

  // 3. Missing configuredAt or FAILED/PARTIAL or foreign SBOM docs never establish Active webhook
  const missingConfigEpoch = deriveWebhookIntegrationStatus({
    projectKey: 'KAN',
    nowMs,
    webhookInfo: {
      url: 'https://example.atlassian.net/x1/hook',
      configured: true,
      configuredAt: null,
      tokenPreview: 'KAN.ab...cd',
    },
    sbomDocuments: [
      {
        id: 'sbom-kan-fail',
        projectKey: 'KAN',
        bomFormat: 'CycloneDX',
        specVersion: '1.5',
        serialNumber: null,
        bomVersion: 1,
        payloadSha256: 'abc',
        lifecycleState: 'FAILED',
        componentCount: 0,
        edgeCount: 0,
        errorSummary: 'Failed',
        ingestedBy: 'ci-sbom-webhook',
        createdAt: '2026-12-17T22:00:00.000Z',
        updatedAt: '2026-12-17T22:00:00.000Z',
      },
      {
        id: 'sbom-other-ok',
        projectKey: 'OTHER',
        bomFormat: 'CycloneDX',
        specVersion: '1.5',
        serialNumber: null,
        bomVersion: 1,
        payloadSha256: 'def',
        lifecycleState: 'COMPLETED',
        componentCount: 1,
        edgeCount: 0,
        errorSummary: null,
        ingestedBy: 'ci-sbom-webhook',
        createdAt: '2026-12-17T22:00:00.000Z',
        updatedAt: '2026-12-17T22:00:00.000Z',
      },
    ],
  });
  assert.equal(missingConfigEpoch.state, 'CONFIGURED');
  assert.equal(missingConfigEpoch.lastVerifiedAt, null);

  // 4. Stale (> 14d) WORKFLOW_GATE_BLOCKED event degrades to Not recently verified (never Active)
  const staleGateUi = deriveJiraIntegrationStatuses({
    projectKey: 'SEC',
    nowMs,
    workflowGateStatus: {
      validatorKey: 'recalltwin-release-gate',
      projectAccessible: true,
      statusCount: 5,
      projectStyle: 'company-managed',
      verifiedRuntimeCheck: false,
    },
    auditEvents: [
      {
        id: 'evt-gate-old',
        lot_id: 'lot-sec-1',
        actor_account_id: 'jira-workflow-gate',
        action_type: 'WORKFLOW_GATE_BLOCKED',
        detail: 'Blocked Jira transition on SEC-5 (REL-1)',
        created_at: '2026-11-15T12:00:00.000Z',
      },
    ],
  });
  assert.equal(staleGateUi.workflowBlocking.active, false);
  assert.equal(staleGateUi.workflowBlocking.badgeLabel, 'Not recently verified');
  assert.match(staleGateUi.workflowBlocking.summary, /older than 14 days/i);

  // 5. Policy update or workspace reset after WORKFLOW_GATE_* invalidates even if verifiedRuntimeCheck=true
  const policyInvalidatedUi = deriveJiraIntegrationStatuses({
    projectKey: 'SEC',
    nowMs,
    workflowGateStatus: {
      validatorKey: 'recalltwin-release-gate',
      projectAccessible: true,
      statusCount: 5,
      projectStyle: 'company-managed',
      verifiedRuntimeCheck: true,
    },
    auditEvents: [
      {
        id: 'evt-gate-1',
        lot_id: 'lot-sec-1',
        actor_account_id: 'jira-workflow-gate',
        action_type: 'WORKFLOW_GATE_PASSED',
        detail: 'Workflow transition cleared for SEC-8 (REL-1)',
        created_at: '2026-12-17T10:00:00.000Z',
      },
      {
        id: 'evt-pol-1',
        lot_id: 'SEC',
        actor_account_id: 'admin-1',
        action_type: 'VULNERABILITY_POLICY_UPDATED',
        detail: 'Updated vulnerability release gate policy',
        created_at: '2026-12-17T14:00:00.000Z',
      },
    ],
  });
  assert.equal(policyInvalidatedUi.workflowBlocking.active, false);
  assert.equal(policyInvalidatedUi.workflowBlocking.badgeLabel, 'Not recently verified');
  assert.match(policyInvalidatedUi.workflowBlocking.summary, /configuration changed/i);

  // 6. Team-managed projects NEVER show Active even if historical WORKFLOW_GATE_* or verifiedRuntimeCheck=true exist
  const teamManagedOverride = deriveJiraIntegrationStatuses({
    projectKey: 'KAN',
    nowMs,
    workflowGateStatus: {
      validatorKey: 'recalltwin-release-gate',
      projectAccessible: true,
      statusCount: 3,
      projectStyle: 'team-managed',
      verifiedRuntimeCheck: true,
    },
    auditEvents: [
      {
        id: 'evt-gate-team',
        lot_id: 'lot-kan-1',
        actor_account_id: 'jira-workflow-gate',
        action_type: 'WORKFLOW_GATE_BLOCKED',
        detail: 'Blocked Jira transition on KAN-9 (REL-1)',
        created_at: '2026-12-17T23:00:00.000Z',
      },
    ],
  });
  assert.equal(teamManagedOverride.workflowBlocking.active, false);
  assert.equal(teamManagedOverride.workflowBlocking.badgeLabel, 'Not active');

  // 7. Backend isFreshProjectWorkflowGateVerified rejects stale, policy-invalidated, cross-project, and team-managed
  assert.equal(
    isFreshProjectWorkflowGateVerified({
      projectKey: 'SEC',
      projectAccessible: true,
      statusCount: 4,
      projectStyle: 'company-managed',
      policyCorrupt: false,
      nowMs,
      auditEvents: [
        {
          action_type: 'WORKFLOW_GATE_BLOCKED',
          detail: 'Blocked Jira transition on OTHER-9 (REL-1)',
          created_at: '2026-12-17T23:00:00.000Z',
        },
      ],
    }),
    false,
  );
  assert.equal(
    isFreshProjectWorkflowGateVerified({
      projectKey: 'SEC',
      projectAccessible: true,
      statusCount: 4,
      projectStyle: 'company-managed',
      policyCorrupt: false,
      nowMs,
      auditEvents: [
        {
          action_type: 'VULNERABILITY_POLICY_UPDATED',
          detail: 'Policy changed',
          created_at: '2026-12-17T18:00:00.000Z',
        },
        {
          action_type: 'WORKFLOW_GATE_BLOCKED',
          detail: 'Blocked Jira transition on SEC-9 (REL-1)',
          created_at: '2026-12-17T23:00:00.000Z',
        },
      ],
    }),
    true,
  );

  // 8. Backend secret rotation updates project-scoped configuredAt metadata
  const store = new Map<string, unknown>();
  const secrets = new Map<string, string>();
  const mockGet = mock.method(kvs, 'get', async (k: string) => store.get(k) ?? null);
  const mockSet = mock.method(kvs, 'set', async (k: string, v: unknown) => {
    store.set(k, v);
  });
  const mockGetSecret = mock.method(kvs, 'getSecret', async (k: string) => secrets.get(k) ?? null);
  const mockSetSecret = mock.method(kvs, 'setSecret', async (k: string, v: string) => {
    secrets.set(k, v);
  });
  t.after(() => {
    mockGet.mock.restore();
    mockSet.mock.restore();
    mockGetSecret.mock.restore();
    mockSetSecret.mock.restore();
  });

  const beforeCfg = await peekSbomWebhookConfig('KAN');
  assert.equal(beforeCfg.configured, false);
  assert.equal(beforeCfg.configuredAt, null);

  const created = await getSbomWebhookConfig(true, false, 'KAN');
  assert.equal(created.configured, true);
  assert.ok(typeof created.configuredAt === 'string' && !Number.isNaN(Date.parse(created.configuredAt)));

  await new Promise((r) => setTimeout(r, 15));
  const rotated = await getSbomWebhookConfig(true, true, 'KAN');
  assert.equal(rotated.configured, true);
  assert.ok(rotated.configuredAt && created.configuredAt && Date.parse(rotated.configuredAt) >= Date.parse(created.configuredAt));
  assert.notEqual(rotated.token, created.token);
});

test('Wave 2 P1-1: policy UX cleanup removes duplicate advisory summary, misleading external icon, and tracks unsaved changes', () => {
  // 1. havePolicyDraftChanges handles severity ordering normalization and real changes
  assert.equal(
    havePolicyDraftChanges(
      { mode: 'ADVISORY_WARNING', blockOnAffectedSeverities: ['HIGH', 'CRITICAL'], blockOnUnknownApplicability: false },
      { mode: 'ADVISORY_WARNING', blockOnAffectedSeverities: ['CRITICAL', 'HIGH'], blockOnUnknownApplicability: false },
    ),
    false,
  );
  assert.equal(
    havePolicyDraftChanges(
      { mode: 'ENFORCE_POLICY', blockOnAffectedSeverities: ['CRITICAL', 'HIGH'], blockOnUnknownApplicability: false },
      { mode: 'ADVISORY_WARNING', blockOnAffectedSeverities: ['CRITICAL', 'HIGH'], blockOnUnknownApplicability: false },
    ),
    true,
  );
  assert.equal(
    havePolicyDraftChanges(
      { mode: 'ADVISORY_WARNING', blockOnAffectedSeverities: ['CRITICAL'], blockOnUnknownApplicability: false },
      { mode: 'ADVISORY_WARNING', blockOnAffectedSeverities: ['CRITICAL', 'HIGH'], blockOnUnknownApplicability: false },
    ),
    true,
  );
  assert.equal(
    havePolicyDraftChanges(
      { mode: 'ADVISORY_WARNING', blockOnAffectedSeverities: ['CRITICAL', 'HIGH'], blockOnUnknownApplicability: true },
      { mode: 'ADVISORY_WARNING', blockOnAffectedSeverities: ['CRITICAL', 'HIGH'], blockOnUnknownApplicability: false },
    ),
    true,
  );

  // 2. validatePolicyDraft rejects Block releases with zero severities and unknown unchecked
  const invalidEnforce = validatePolicyDraft({
    mode: 'ENFORCE_POLICY',
    blockOnAffectedSeverities: [],
    blockOnUnknownApplicability: false,
  });
  assert.equal(invalidEnforce.valid, false);
  if (!invalidEnforce.valid) {
    assert.match(invalidEnforce.error, /at least one severity/i);
  }
  assert.equal(
    validatePolicyDraft({
      mode: 'ENFORCE_POLICY',
      blockOnAffectedSeverities: [],
      blockOnUnknownApplicability: true,
    }).valid,
    true,
  );

  // 3. VulnerabilityPolicyPanel removes duplicate adv.summary and misleading external-link SVG, preserves Save/Cancel & navigation guard
  const vulnSrc = readUiSource('components/VulnerabilityPolicyPanel.tsx');
  const appSrc = readUiSource('App.tsx');
  const advSummaryBlocks = vulnSrc.match(/\{adv\?\.summary &&/g) ?? [];
  assert.equal(advSummaryBlocks.length, 2); // 1 truncated cell in table + 1 full summary in Review detail drawer (was 3)
  assert.equal(vulnSrc.includes('M9.5 3H13V6.5'), false);
  assert.match(vulnSrc, /rt-disclosure-chevron/);
  assert.match(vulnSrc, /Unsaved changes/);
  assert.match(vulnSrc, /Pending save/);
  assert.match(vulnSrc, /handleDiscardPolicyChanges/);
  assert.match(vulnSrc, /onUnsavedPolicyChange/);
  assert.equal((vulnSrc.match(/rt-btn-primary/g) ?? []).length, 1);
  assert.match(appSrc, /pendingPolicyLeaveAction/);
  assert.match(appSrc, /Keep editing/);
  assert.match(appSrc, /Discard &amp; continue/);
});

test('Wave 2 P1-3: consistent SBOM import terminology, validation states, sample asset, and dropzone contracts', () => {
  // 1. Sample CycloneDX asset preserves format, filename, and valid payload
  assert.equal(SAMPLE_SBOM_FILENAME, 'sample-cyclonedx-1.5.json');
  const sampleRaw = buildSampleCycloneDxSbomJson();
  const sampleParsed = JSON.parse(sampleRaw) as {
    bomFormat: string;
    specVersion: string;
    metadata?: { component?: { name?: string } };
    components?: Array<{ name: string; version: string }>;
  };
  assert.equal(sampleParsed.bomFormat, 'CycloneDX');
  assert.equal(sampleParsed.specVersion, '1.5');
  assert.equal(sampleParsed.metadata?.component?.name, 'sample-web-service');
  assert.equal(sampleParsed.components?.length, 2);
  assert.equal(validateClientCycloneDxJson(sampleRaw), null);

  const sampleSummary = inspectClientCycloneDxSummary(sampleRaw);
  assert.equal(sampleSummary.valid, true);
  assert.equal(sampleSummary.specVersion, '1.5');
  assert.equal(sampleSummary.componentCount, 2);
  assert.equal(sampleSummary.dependencyCount, 1);

  // 2. Client validation distinguishes empty, oversized, invalid JSON, SPDX, and empty components
  assert.match(validateClientCycloneDxJson('   ') ?? '', /Select a CycloneDX JSON file/);
  assert.match(validateClientCycloneDxJson('{broken') ?? '', /Invalid file: expected valid JSON/);
  assert.match(
    validateClientCycloneDxJson(JSON.stringify({ spdxVersion: 'SPDX-2.3', SPDXID: 'SPDXRef-DOCUMENT' })) ?? '',
    /Unsupported format: expected CycloneDX 1\.4–1\.6 JSON/,
  );
  assert.match(
    validateClientCycloneDxJson(JSON.stringify({ bomFormat: 'CycloneDX', specVersion: '1.5', components: [] })) ?? '',
    /No packages found in this SBOM file/,
  );
  const tooBig = ' '.repeat(MAX_SBOM_UPLOAD_BYTES + 10);
  assert.match(validateClientCycloneDxJson(`{"x":"${tooBig}"}`) ?? '', /exceeding/);

  // 3. Consistent "+ Import SBOM" / "Import SBOM" across all entry points and modal
  const appSrc = readUiSource('App.tsx');
  const releasesSrc = readUiSource('components/ReleasesWorkspace.tsx');
  const vulnSrc = readUiSource('components/VulnerabilityPolicyPanel.tsx');
  const secSrc = readUiSource('components/SecurityOverviewBar.tsx');
  const mcpSrc = readUiSource('components/McpConsolePanel.tsx');
  const sbomSrc = readUiSource('components/SbomImportModal.tsx');

  for (const src of [appSrc, releasesSrc, vulnSrc, secSrc, mcpSrc]) {
    assert.match(src, /\+ Import SBOM/);
    assert.equal(src.includes('+ Upload SBOM'), false);
    assert.equal(src.includes('+ Upload package file'), false);
  }
  assert.equal(mcpSrc.includes('Re-scan'), false);
  assert.match(mcpSrc, /Import update/);
  assert.equal(sbomSrc.includes('Import package list'), false);
  assert.match(sbomSrc, /Import SBOM/);
  assert.match(sbomSrc, /Importing SBOM\.\.\./);
  assert.match(sbomSrc, /Duplicate SBOM skipped|Duplicate imports are safely skipped/);
  assert.match(sbomSrc, /onDrop=/);
  assert.match(sbomSrc, /sample-cyclonedx-1\.5\.json/);
  assert.match(sbomSrc, /not real customer inventory/i);
  assert.match(releasesSrc, /example test data, not real project inventory/i);
});

test('Wave 2 P1-2: simulator evaluates PASS, BLOCKED, WARN, multiple findings, empty state, and read-only contracts', () => {
  // 1. Empty target lot returns null safely
  assert.equal(simulateReleaseGateEvaluation({ targetLot: null, blast: null }), null);

  const clearedLot = {
    id: 'lot-lodash',
    lotCode: 'CDX-LODASH-916F',
    partNumber: 'lodash',
    partName: 'npm:lodash@4.17.21',
    supplierId: 'sup-npm',
    firmwareVersion: '4.17.21',
    status: 'CLEARED' as const,
    unitCount: 940,
    unitCostUsd: 60,
  };
  const heldLot = {
    id: 'lot-express',
    lotCode: 'CDX-EXPRESS-D628',
    partNumber: 'express',
    partName: 'npm:express@4.18.2',
    supplierId: 'sup-npm',
    firmwareVersion: '4.18.2',
    status: 'QUARANTINED' as const,
    unitCount: 1850,
    unitCostUsd: 120,
  };
  const reviewLot = {
    id: 'lot-jwt',
    lotCode: 'REL-JWT-421',
    partNumber: '@acme/auth-jwt',
    partName: '@acme/auth-jwt@4.2.1',
    supplierId: 'sup-npm',
    firmwareVersion: '4.2.1',
    status: 'AT_RISK' as const,
    unitCount: 420,
    unitCostUsd: 210,
  };

  const baseBlast: BlastRadiusResult = {
    rootId: 'lot-lodash',
    affectedLots: [clearedLot],
    affectedAssemblies: [
      { id: 'asm-1', name: 'Customer Account Portal', productLine: 'Identity', regulatedStandard: 'SOC2_TYPE_II' as const, slaPenaltyPerDayUsd: 9200, lotIds: ['lot-lodash'] },
    ],
    affectedArtifacts: [],
    containmentRiskScore: 15,
    actionPriority: 'LOW',
    fdaRecallClass: 'CLASS_III',
    rippleIndex: 1,
    unitsAtRisk: 940,
    dailySlaExposureUsd: 9200,
    estimatedRecallCostUsd: 56400,
    recommendedAction: 'Monitor package',
    graphNodes: [],
    graphEdges: [],
    truncated: false,
  };

  const makeAdvisory = (
    id: string,
    primaryId: string,
    primarySeverity: AdvisoryRecord['primarySeverity'],
    cvssScore: number,
    summary: string,
  ): AdvisoryRecord => ({
    id,
    projectKey: 'KAN',
    advisoryKeySha256: `sha-${id}`,
    sourceName: 'NVD',
    primaryId,
    sourceUrl: null,
    aliasesJson: null,
    primarySeverity,
    cvssVersion: '3.1',
    cvssScore,
    cvssVector: null,
    ratingsJson: null,
    cwesJson: null,
    summary,
    description: null,
    referencesJson: null,
    recommendationText: null,
    publishedAt: null,
    updatedAt: null,
    ingestedUpdatedAt: '2026-12-17T00:00:00.000Z',
  });

  const makeFinding = (
    id: string,
    lotId: string,
    advisoryId: string,
    applicabilityStatus: PackageFindingRecord['applicabilityStatus'],
    fixedVersion: string | null,
    affectedRangeRaw: string | null,
  ): PackageFindingRecord => ({
    id,
    projectKey: 'KAN',
    lotId,
    advisoryId,
    applicabilityStatus,
    matchConfidence: affectedRangeRaw ? 'RANGE_EVALUATED' : 'EXACT_PURL_VERSION',
    evidenceSource: applicabilityStatus === 'FIXED' ? 'CYCLONEDX_VEX' : 'CYCLONEDX_VULNERABILITIES',
    analysisState: null,
    analysisJustification: null,
    analysisDetail: null,
    affectedRangeRaw,
    fixedVersion,
    fixProvenance: fixedVersion ? 'VERIFIED_ADVISORY_FIELD' : 'NONE',
    recommendedUpgrade: null,
    sourceSbomId: 'sbom-1',
    createdBy: 'system',
    updatedBy: 'system',
    createdAt: '2026-12-17T00:00:00.000Z',
    updatedAt: '2026-12-17T00:00:00.000Z',
  });

  const advisories: AdvisoryRecord[] = [
    makeAdvisory('adv-crit', 'CVE-2026-4108', 'CRITICAL', 9.8, 'JWT signature bypass'),
    makeAdvisory('adv-high', 'CVE-2024-29041', 'HIGH', 7.5, 'Open redirect in Express'),
    makeAdvisory('adv-fixed', 'CVE-2021-23337', 'MEDIUM', 5.5, 'Fixed command injection'),
  ];

  // 2. Passing simulation (CLEARED + ENFORCE_POLICY + resolved finding)
  const passResult = simulateReleaseGateEvaluation({
    targetLot: clearedLot,
    blast: baseBlast,
    advisories,
    packageFindings: [makeFinding('f-fixed', 'lot-lodash', 'adv-fixed', 'FIXED', '4.17.21', '< 4.17.21')],
    vulnerabilityPolicy: {
      mode: 'ENFORCE_POLICY',
      blockOnAffectedSeverities: ['CRITICAL', 'HIGH'],
      blockOnUnknownApplicability: false,
    },
    linkedIssueKeys: ['KAN-15'],
  });
  assert.ok(passResult);
  assert.equal(passResult.verdict, 'PASS');
  assert.equal(passResult.blockingItems.length, 0);
  assert.equal(passResult.warningItems.length, 0);
  assert.ok(passResult.informationalItems.some((i) => /resolved/i.test(i.title)));
  assert.ok(passResult.informationalItems.some((i) => /Read-only check only/i.test(i.title)));
  assert.match(passResult.headline, /would pass/i);

  // 3. Warning-only simulation (ADVISORY_WARNING + AT_RISK + AFFECTED + UNKNOWN findings)
  const warnResult = simulateReleaseGateEvaluation({
    targetLot: reviewLot,
    blast: { ...baseBlast, rootId: 'lot-jwt', affectedLots: [reviewLot] },
    advisories,
    packageFindings: [
      makeFinding('f-crit', 'lot-jwt', 'adv-crit', 'AFFECTED', '4.3.0', '< 4.3.0'),
      makeFinding('f-unk', 'lot-jwt', 'adv-high', 'UNKNOWN', null, '<= 4.2.1'),
    ],
    vulnerabilityPolicy: {
      mode: 'ADVISORY_WARNING',
      blockOnAffectedSeverities: ['CRITICAL', 'HIGH'],
      blockOnUnknownApplicability: false,
    },
  });
  assert.ok(warnResult);
  assert.equal(warnResult.verdict, 'WARN');
  assert.equal(warnResult.blockingItems.length, 0);
  assert.equal(warnResult.warningItems.length, 3); // AT_RISK hold caution + 2 advisory findings
  assert.ok(warnResult.warningItems.some((w) => w.actionTarget === 'FINDING' && w.finding?.id === 'f-crit'));
  assert.match(warnResult.headline, /pass with advisory warnings/i);

  // 4. Blocked simulation with multiple findings (QUARANTINED hold + ENFORCE_POLICY + truncated fallback check)
  const blockedResult = simulateReleaseGateEvaluation({
    targetLot: heldLot,
    blast: { ...baseBlast, rootId: 'lot-express', affectedLots: [heldLot], truncated: true, truncationReason: 'Visited 500 edge limit' },
    advisories,
    packageFindings: [
      makeFinding('f-exp-high', 'lot-express', 'adv-high', 'AFFECTED', '4.19.2', '< 4.19.2'),
      makeFinding('f-exp-unk', 'lot-express', 'adv-crit', 'UNKNOWN', null, null),
    ],
    vulnerabilityPolicy: {
      mode: 'ENFORCE_POLICY',
      blockOnAffectedSeverities: ['CRITICAL', 'HIGH'],
      blockOnUnknownApplicability: false,
    },
    linkedIssueKeys: ['KAN-9'],
  });
  assert.ok(blockedResult);
  assert.equal(blockedResult.verdict, 'BLOCKED');
  assert.equal(blockedResult.blockingItems.length, 3); // hold + f-exp-high + graph-truncated
  assert.equal(blockedResult.warningItems.length, 1); // f-exp-unk (since blockOnUnknownApplicability=false)
  assert.ok(blockedResult.blockingItems.some((b) => b.actionTarget === 'RELEASE'));
  assert.ok(blockedResult.blockingItems.some((b) => b.actionTarget === 'FINDING' && b.finding?.id === 'f-exp-high'));
  assert.equal(blockedResult.conditions.find((c) => c.id === 'GRAPH')?.badgeLabel, 'Incomplete');

  // 5. Corrupt policy fails closed cleanly with POLICY action link
  const corruptBlocked = simulateReleaseGateEvaluation({
    targetLot: clearedLot,
    blast: baseBlast,
    vulnerabilityPolicyCorrupt: true,
    vulnerabilityPolicyError: 'Unsupported array',
  });
  assert.equal(corruptBlocked?.verdict, 'BLOCKED');
  assert.equal(corruptBlocked?.blockingItems[0]?.actionTarget, 'POLICY');

  // 6. Plain-language scenario outcome helper avoids raw enum jargon
  const plainReroute = describeScenarioPlainOutcome(
    {
      scenario: 'REROUTE_BACKUP',
      targetLotId: 'lot-express',
      baselineExposureUsd: 10000,
      simulatedExposureUsd: 4000,
      savingsUsd: 6000,
      exposureReductionPct: 60,
      backupSupplierName: 'Verified Mirror',
      capacityCoveragePct: 100,
      recommendedDisposition: 'RETURN_TO_VENDOR_SCAR',
      summary: 'raw summary',
    },
    7,
  );
  assert.match(plainReroute, /Verified Mirror \(100% capacity covered\)/);

  // 7. SimulationPanel & App wiring stay read-only and link to existing destinations
  const simSrc = readUiSource('components/SimulationPanel.tsx');
  const appSrc = readUiSource('App.tsx');
  const chartSrc = readUiSource('components/PrecisionExposureChart.tsx');
  assert.match(simSrc, /Simulation preview only:/);
  assert.match(simSrc, /never changes release status, Jira issues, or audit logs/);
  assert.match(simSrc, /No release selected to simulate/);
  assert.match(simSrc, /onInspectFinding/);
  assert.match(simSrc, /onOpenPolicySettings/);
  assert.match(simSrc, /onInspectRelease/);
  assert.equal(simSrc.includes('invoke('), false);
  assert.match(appSrc, /simulationError/);
  assert.equal(chartSrc.includes('Modeled Day {activeDay} mix:'), false);
});

test('Wave 2 P1-4: Jira Issue Panel resolves multiple linked lots, permission/error states, clear gate narrative, and demo safeguards', () => {
  // 1. Multiple linked releases resolved in deterministic order for the active Jira issue
  const lotExpress = {
    id: 'lot-express',
    lotCode: 'CDX-EXPRESS-1',
    partNumber: 'express',
    partName: 'npm:express@4.18.2',
    supplierId: 'sup-1',
    firmwareVersion: '4.18.2',
    status: 'QUARANTINED' as const,
    unitCount: 100,
    unitCostUsd: 50,
  };
  const lotLodash = {
    id: 'lot-lodash',
    lotCode: 'CDX-LODASH-1',
    partNumber: 'lodash',
    partName: 'npm:lodash@4.17.21',
    supplierId: 'sup-1',
    firmwareVersion: '4.17.21',
    status: 'CLEARED' as const,
    unitCount: 200,
    unitCostUsd: 20,
  };
  const lotUnrelated = {
    id: 'lot-other',
    lotCode: 'REL-OTHER-1',
    partNumber: 'axios',
    partName: 'npm:axios@1.7.0',
    supplierId: 'sup-1',
    firmwareVersion: '1.7.0',
    status: 'CLEARED' as const,
    unitCount: 50,
    unitCostUsd: 10,
  };

  const multiLinked = resolveLinkedLotsForIssue({
    issueKey: 'KAN-9',
    linkedLotId: 'lot-express',
    dataset: {
      lots: [lotExpress, lotLodash, lotUnrelated],
      artifacts: [
        { id: 'art-9', kind: 'JIRA_ISSUE', externalKey: 'KAN-9', title: 'Gate check', url: '/browse/KAN-9' },
        { id: 'art-15', kind: 'JIRA_ISSUE', externalKey: 'KAN-15', title: 'Other gate', url: '/browse/KAN-15' },
      ],
      edges: [
        { sourceId: 'lot-express', targetId: 'art-9', relation: 'TRACKED_IN_JIRA' },
        { sourceId: 'lot-lodash', targetId: 'art-9', relation: 'TRACKED_IN_JIRA' },
        { sourceId: 'lot-other', targetId: 'art-15', relation: 'TRACKED_IN_JIRA' },
      ],
    },
  });
  assert.deepEqual(
    multiLinked.map((l) => l.id),
    ['lot-express', 'lot-lodash'],
  );

  // 2. Permission denial vs generic error classification
  const permErr = classifyIssuePanelError('Permission denied: BROWSE_PROJECTS required in KAN');
  assert.equal(permErr.kind, 'PERMISSION_DENIED');
  assert.match(permErr.title, /Missing Jira permissions/);

  const netErr = classifyIssuePanelError('Storage read timeout');
  assert.equal(netErr.kind, 'ERROR');
  assert.match(netErr.title, /Unable to load release gate details/);

  // 3. Clear narrative for Blocked, Ready, and Status unavailable
  const blockedView = resolveIssueGatePresentation({
    status: 'BLOCKED',
    reason: 'Express 4.18.2 is on manual release hold.',
    warnings: [],
    vulnerabilityCounts: { affected: 1, unknown: 0, fixed: 0, notAffected: 0 },
    findingsTruncated: false,
    policyMode: 'ENFORCE_POLICY',
    policyCorrupt: false,
  });
  const blockedStory = buildIssueGateNarrative({
    issueKey: 'KAN-9',
    gateView: blockedView,
    inspectedLot: lotExpress,
    linkedCount: 2,
    linkedReleaseLabel: 'Express 4.18.2',
  });
  assert.match(blockedStory.headline, /blocked for KAN-9/i);
  assert.match(blockedStory.whyText, /manual release hold/);
  assert.match(blockedStory.nextStepText, /hold/i);

  const readyView = resolveIssueGatePresentation({
    status: 'CLEARED',
    reason: null,
    warnings: [],
    vulnerabilityCounts: { affected: 0, unknown: 0, fixed: 1, notAffected: 0 },
    findingsTruncated: false,
    policyMode: 'ADVISORY_WARNING',
    policyCorrupt: false,
  });
  const readyStory = buildIssueGateNarrative({
    issueKey: 'KAN-15',
    gateView: readyView,
    inspectedLot: lotLodash,
    linkedCount: 1,
    linkedReleaseLabel: 'Lodash 4.17.21',
  });
  assert.match(readyStory.headline, /pass/i);
  assert.match(readyStory.nextStepText, /does not approve or change Jira issue status/i);

  const unavailView = resolveIssueGatePresentation(undefined);
  const unavailStory = buildIssueGateNarrative({
    issueKey: 'KAN-9',
    gateView: unavailView,
    linkedCount: 1,
    linkedReleaseLabel: 'Express 4.18.2',
  });
  assert.match(unavailStory.headline, /could not be confirmed/i);

  // 4. Issue Panel, App & McpConsolePanel enforce read-only disclosure, navigation links, and demo confirmation
  const issueSrc = readUiSource('components/JiraIssuePanel.tsx');
  const appSrc = readUiSource('App.tsx');
  const mcpSrc = readUiSource('components/McpConsolePanel.tsx');
  assert.match(issueSrc, /Viewing this panel is read-only and does not approve or change release status/);
  assert.match(issueSrc, /No linked release/);
  assert.match(issueSrc, /Open release details/);
  assert.match(issueSrc, /Review security findings/);
  assert.match(issueSrc, /Confirm & load example data/);
  assert.match(issueSrc, /Example data only/);
  assert.match(appSrc, /classifyIssuePanelError/);
  assert.match(appSrc, /recalltwin-command-center/);
  assert.match(appSrc, /Confirm &amp; load demo data/);
  assert.equal((mcpSrc.match(/rt-btn-primary/g) ?? []).length, 1);
  assert.match(mcpSrc, /Confirm Load Demo Data/);
});

test('Wave 2 P2-1: Releases table eliminates cramped laptop columns and provides accessible compact mobile cards', () => {
  const releasesSrc = readUiSource('components/ReleasesWorkspace.tsx');
  const stylesSrc = fs.readFileSync(path.resolve(__dirname, '../../static/ui/src/styles.css'), 'utf8');

  // ReleasesWorkspace provides mobile sort/select bar, semantic card data labels, accessible checkbox hit area, and non-clipped package row
  assert.match(releasesSrc, /rt-releases-sheet/);
  assert.match(releasesSrc, /rt-releases-table/);
  assert.match(releasesSrc, /rt-mobile-table-bar/);
  assert.match(releasesSrc, /aria-label="Sort releases by"/);
  assert.match(releasesSrc, /rt-checkbox-hit/);
  assert.match(releasesSrc, /rt-pkg-name-btn/);
  assert.match(releasesSrc, /rt-services-summary/);
  assert.match(releasesSrc, /data-label="Services"/);

  // CSS balances 1081-1200px laptop grid, uses container queries on releases-sheet & detail-pane, and renders stacked rows below 600px
  assert.match(stylesSrc, /\.rt-releases-sheet\s*\{\s*container:\s*releases-sheet\s*\/\s*inline-size;/);
  assert.match(stylesSrc, /@media \(max-width:\s*1200px\)[\s\S]*grid-template-columns:\s*minmax\(0,\s*1fr\)\s*348px;/);
  assert.match(stylesSrc, /@container releases-sheet \(inline-size < 780px\)/);
  assert.match(stylesSrc, /@container releases-sheet \(inline-size < 600px\)[\s\S]*\.rt-mobile-table-bar[\s\S]*\.rt-releases-table thead\s*\{\s*display:\s*none;/);
  assert.match(stylesSrc, /@container detail-pane \(inline-size < 380px\)[\s\S]*grid-template-columns:\s*repeat\(2,\s*minmax\(0,\s*1fr\)\)/);
  assert.match(stylesSrc, /\.rt-checkbox-hit[\s\S]*min-width:\s*24px;[\s\S]*min-height:\s*24px;/);
});

test('Wave 2 P2-2: Command Palette scroll/shortcuts, Audit empty/reset clarity, and readable MCP selectors', () => {
  const paletteSrc = readUiSource('components/CommandPaletteModal.tsx');
  const releasesSrc = readUiSource('components/ReleasesWorkspace.tsx');
  const appSrc = readUiSource('App.tsx');
  const mcpSrc = readUiSource('components/McpConsolePanel.tsx');

  // Palette keeps active option scrolled into view, keyboard trigger has accessible label/shortcuts, and overflow menu closes on Escape
  assert.match(paletteSrc, /optionRefs\.current\[activeIndex\]\?\.scrollIntoView/);
  assert.match(releasesSrc, /aria-label="Open command palette"/);
  assert.match(releasesSrc, /aria-keyshortcuts="Control\+k Meta\+k"/);
  assert.match(releasesSrc, /if \(!showMoreMenu\) return;[\s\S]*e\.key === 'Escape'/);
  assert.match(releasesSrc, /\{showOwnerTools \? 'Close' : 'Change'\}/);

  // Palette VIEW_AUDIT_LOG passes readable package baseName with monotonic auditFilterToken
  assert.match(appSrc, /auditFilterToken/);
  assert.match(appSrc, /formatPackageParts\(currentLot, currentIdentity\)\.baseName/);

  // Audit empty vs filter-no-match states are distinct with inline Reset filters CTA, and MCP uses readable package/issue selectors
  assert.match(mcpSrc, /No activity recorded in this project yet/);
  assert.match(mcpSrc, /No recorded audit events match the current filters/);
  assert.match(mcpSrc, /Reset filters/);
  assert.match(mcpSrc, /aria-label="Target package release"/);
  assert.match(mcpSrc, /aria-label="Target Jira issue"/);
  assert.match(mcpSrc, /Custom release ID or code/);
  assert.match(mcpSrc, /hasProjectScope && !key\.startsWith/);
});

test('Remediation P0: Gate simulator fails closed on missing target and truncated findings under ENFORCE_POLICY', () => {
  const baseBlast: BlastRadiusResult = {
    rootId: 'lot-lodash',
    affectedLots: [
      {
        id: 'lot-lodash',
        lotCode: 'CDX-LODASH-1',
        partNumber: 'lodash',
        partName: 'npm:lodash@4.17.21',
        supplierId: 'sup-npm',
        firmwareVersion: '4.17.21',
        status: 'CLEARED',
        unitCount: 100,
        unitCostUsd: 10,
      },
    ],
    affectedAssemblies: [],
    affectedArtifacts: [],
    containmentRiskScore: 0,
    actionPriority: 'LOW',
    fdaRecallClass: 'CLASS_III',
    rippleIndex: 0,
    unitsAtRisk: 100,
    dailySlaExposureUsd: 0,
    estimatedRecallCostUsd: 0,
    recommendedAction: 'Monitor',
    graphNodes: [],
    graphEdges: [],
    truncated: false,
  };

  // 1. Missing targetLot never produces PASS or synthetic CLEARED record
  assert.equal(
    simulateReleaseGateEvaluation({
      targetLot: null,
      blast: baseBlast,
      findingsTruncated: false,
    }),
    null,
  );
  const simPanelSrc = readUiSource('components/SimulationPanel.tsx');
  assert.equal(simPanelSrc.includes("status: 'CLEARED'"), false);
  assert.match(simPanelSrc, /Release details unavailable for simulation/);

  // 2. Truncated findings under ENFORCE_POLICY produces INDETERMINATE (fails closed)
  const enforceTruncated = simulateReleaseGateEvaluation({
    targetLot: baseBlast.affectedLots[0],
    blast: baseBlast,
    findingsTruncated: true,
    vulnerabilityPolicy: {
      mode: 'ENFORCE_POLICY',
      blockOnAffectedSeverities: ['CRITICAL', 'HIGH'],
      blockOnUnknownApplicability: false,
    },
  });
  assert.equal(enforceTruncated?.verdict, 'INDETERMINATE');
  assert.equal(enforceTruncated?.blockingItems.some((b) => b.id === 'findings-truncated'), true);
  assert.equal(enforceTruncated?.conditions.find((c) => c.id === 'FINDINGS')?.badgeLabel, 'Fail closed');

  // 3. Truncated findings under ADVISORY_WARNING yields WARN (not silent PASS)
  const warnTruncated = simulateReleaseGateEvaluation({
    targetLot: baseBlast.affectedLots[0],
    blast: baseBlast,
    findingsTruncated: true,
    vulnerabilityPolicy: {
      mode: 'ADVISORY_WARNING',
      blockOnAffectedSeverities: ['CRITICAL', 'HIGH'],
      blockOnUnknownApplicability: false,
    },
  });
  assert.equal(warnTruncated?.verdict, 'WARN');
  assert.equal(warnTruncated?.warningItems.some((w) => w.id === 'findings-truncated'), true);

  // 4. Null blast when target exists warns gracefully instead of asserting full graph verification
  const nullBlast = simulateReleaseGateEvaluation({
    targetLot: baseBlast.affectedLots[0],
    blast: null,
    vulnerabilityPolicy: {
      mode: 'ADVISORY_WARNING',
      blockOnAffectedSeverities: ['CRITICAL'],
      blockOnUnknownApplicability: false,
    },
  });
  assert.equal(nullBlast?.verdict, 'WARN');
  assert.equal(nullBlast?.conditions.find((c) => c.id === 'GRAPH')?.badgeLabel, 'Unavailable');
});

test('Remediation P1: Workflow-gate verification remains consistent across >25 unrelated events and expanded audit views', () => {
  const nowMs = Date.parse('2026-12-18T12:00:00.000Z');
  const recentGateEvent = {
    id: 'evt-gate-valid',
    lot_id: 'lot-sec-1',
    actor_account_id: 'jira-workflow-gate',
    action_type: 'WORKFLOW_GATE_BLOCKED',
    detail: 'Blocked Jira transition on SEC-12 (REL-1)',
    created_at: '2026-12-17T08:00:00.000Z',
  };
  const thirtyUnrelated = Array.from({ length: 30 }, (_, idx) => ({
    id: `evt-other-${idx}`,
    lot_id: 'lot-sec-1',
    actor_account_id: 'user-1',
    action_type: 'STATUS_CLEARED',
    detail: `Status check ${idx}`,
    created_at: `2026-12-18T00:${String(idx).padStart(2, '0')}:00.000Z`,
  }));

  // Targeted backend query sees the gate event even though first 25 general rows contain only unrelated events
  const gateEvidence = evaluateProjectWorkflowGateEvidence({
    projectKey: 'SEC',
    projectAccessible: true,
    statusCount: 4,
    projectStyle: 'company-managed',
    policyCorrupt: false,
    nowMs,
    auditEvents: [recentGateEvent],
  });
  assert.deepEqual(gateEvidence, {
    verifiedRuntimeCheck: true,
    lastVerifiedAt: recentGateEvent.created_at,
    verificationReason: null,
  });

  // Initial dashboard view (first 25 unrelated events + backend workflowGateStatus) and expanded view agree: BOTH Active
  const initialUi = deriveJiraIntegrationStatuses({
    projectKey: 'SEC',
    nowMs,
    workflowGateStatus: {
      validatorKey: 'recalltwin-release-gate',
      projectAccessible: true,
      statusCount: 4,
      projectStyle: 'company-managed',
      ...gateEvidence,
    },
    auditEvents: thirtyUnrelated.slice(0, 25),
  });
  const expandedUi = deriveJiraIntegrationStatuses({
    projectKey: 'SEC',
    nowMs,
    workflowGateStatus: {
      validatorKey: 'recalltwin-release-gate',
      projectAccessible: true,
      statusCount: 4,
      projectStyle: 'company-managed',
      ...gateEvidence,
    },
    auditEvents: [...thirtyUnrelated, recentGateEvent],
  });
  assert.equal(initialUi.workflowBlocking.active, true);
  assert.equal(initialUi.workflowBlocking.badgeLabel, 'Active');
  assert.equal(initialUi.workflowBlocking.lastVerifiedAt, recentGateEvent.created_at);
  assert.deepEqual(expandedUi.workflowBlocking, initialUi.workflowBlocking);

  // When backend explicitly resolved INVALIDATED_BY_CONFIG or NOT_VERIFIED, expanding older audit events never flips it Active
  const invalidatedEvidence = evaluateProjectWorkflowGateEvidence({
    projectKey: 'SEC',
    projectAccessible: true,
    statusCount: 4,
    projectStyle: 'company-managed',
    policyCorrupt: false,
    nowMs,
    auditEvents: [
      recentGateEvent,
      {
        id: 'evt-pol-new',
        lot_id: 'SEC',
        actor_account_id: 'admin-1',
        action_type: 'VULNERABILITY_POLICY_UPDATED',
        detail: 'Updated mode',
        created_at: '2026-12-18T10:00:00.000Z',
      },
    ],
  });
  assert.equal(invalidatedEvidence.verifiedRuntimeCheck, false);
  assert.equal(invalidatedEvidence.verificationReason, 'INVALIDATED_BY_CONFIG');

  const initialInvalidatedUi = deriveJiraIntegrationStatuses({
    projectKey: 'SEC',
    nowMs,
    workflowGateStatus: {
      validatorKey: 'recalltwin-release-gate',
      projectAccessible: true,
      statusCount: 4,
      projectStyle: 'company-managed',
      ...invalidatedEvidence,
    },
    auditEvents: thirtyUnrelated.slice(0, 25),
  });
  const expandedInvalidatedUi = deriveJiraIntegrationStatuses({
    projectKey: 'SEC',
    nowMs,
    workflowGateStatus: {
      validatorKey: 'recalltwin-release-gate',
      projectAccessible: true,
      statusCount: 4,
      projectStyle: 'company-managed',
      ...invalidatedEvidence,
    },
    auditEvents: [...thirtyUnrelated, recentGateEvent],
  });
  assert.equal(initialInvalidatedUi.workflowBlocking.badgeLabel, 'Not recently verified');
  assert.equal(expandedInvalidatedUi.workflowBlocking.badgeLabel, 'Not recently verified');

  // Foreign-project gate events never verify SEC even when unrelated events fill page 1
  const foreignOnly = evaluateProjectWorkflowGateEvidence({
    projectKey: 'SEC',
    projectAccessible: true,
    statusCount: 4,
    projectStyle: 'company-managed',
    policyCorrupt: false,
    nowMs,
    auditEvents: [
      {
        ...recentGateEvent,
        detail: 'Blocked Jira transition on OTHER-99 (REL-1)',
      },
    ],
  });
  assert.equal(foreignOnly.verifiedRuntimeCheck, false);
  assert.equal(foreignOnly.verificationReason, 'NOT_VERIFIED');
});

test('Remediation P2: Legacy webhook secret without configuredAt reads passively and clarifies awaiting post-upgrade delivery', async (t) => {
  const secretStore = new Map<string, string>([
    ['sbom:ingestSecret:LEG', 'LEG.' + 'a'.repeat(48)],
  ]);
  const metaStore = new Map<string, unknown>();
  let secretWrites = 0;
  let metaWrites = 0;

  t.mock.method(kvs, 'getSecret', async (key: string) => secretStore.get(key));
  t.mock.method(kvs, 'setSecret', async (key: string, val: string) => {
    secretWrites += 1;
    secretStore.set(key, val);
  });
  t.mock.method(kvs, 'get', async (key: string) => metaStore.get(key));
  t.mock.method(kvs, 'set', async (key: string, val: unknown) => {
    metaWrites += 1;
    metaStore.set(key, val);
  });

  // 1. Passive peek does NOT write metadata, fabricate configuredAt, auto-rotate, or leak raw secret
  const peekedLegacy = await peekSbomWebhookConfig('LEG');
  assert.equal(peekedLegacy.configured, true);
  assert.equal(peekedLegacy.configuredAt, null);
  assert.equal(peekedLegacy.token, undefined);
  assert.equal(secretWrites, 0);
  assert.equal(metaWrites, 0);

  const nowMs = Date.parse('2026-12-18T12:00:00.000Z');

  // 2. Legacy secret without delivery vs with pre-upgrade delivery stays CONFIGURED with honest awaiting-delivery guidance
  const legacyNoDelivery = deriveWebhookIntegrationStatus({
    projectKey: 'LEG',
    nowMs,
    webhookInfo: { ...peekedLegacy, url: 'https://example.atlassian.net/x1/hook' },
  });
  assert.equal(legacyNoDelivery.state, 'CONFIGURED');
  assert.match(legacyNoDelivery.summary, /awaiting a verifiable post-upgrade delivery/i);

  const legacyWithPastDelivery = deriveWebhookIntegrationStatus({
    projectKey: 'LEG',
    nowMs,
    webhookInfo: { ...peekedLegacy, url: 'https://example.atlassian.net/x1/hook' },
    auditEvents: [
      {
        id: 'evt-leg-1',
        lot_id: 'lot-leg-1',
        actor_account_id: 'ci-sbom-webhook',
        action_type: 'SBOM_INGESTED',
        detail: 'Ingested before configuredAt metadata existed',
        created_at: '2026-12-18T10:00:00.000Z',
      },
    ],
  });
  assert.equal(legacyWithPastDelivery.state, 'CONFIGURED');
  assert.match(legacyWithPastDelivery.summary, /awaiting a verifiable post-upgrade delivery/i);

  // 3. Failed/partial webhook audit event never elevates status to Active even with valid configuredAt
  const rotatedConfig = await getSbomWebhookConfig(false, true, 'LEG');
  assert.equal(rotatedConfig.configured, true);
  assert.ok(rotatedConfig.configuredAt);
  assert.equal(secretWrites, 1);
  assert.equal(metaWrites, 1);

  const failedDeliveryStatus = deriveWebhookIntegrationStatus({
    projectKey: 'LEG',
    nowMs: Date.parse(rotatedConfig.configuredAt!) + 60_000,
    webhookInfo: { ...rotatedConfig, url: 'https://example.atlassian.net/x1/hook' },
    auditEvents: [
      {
        id: 'evt-leg-fail',
        lot_id: 'sbom-leg-1',
        actor_account_id: 'ci-sbom-webhook',
        action_type: 'SBOM_INGEST_FAILED',
        detail: 'FAILED payload validation',
        created_at: new Date(Date.parse(rotatedConfig.configuredAt!) + 30_000).toISOString(),
      },
    ],
  });
  assert.equal(failedDeliveryStatus.state, 'CONFIGURED');
  assert.equal(failedDeliveryStatus.lastVerifiedAt, null);

  // 4. Qualifying post-rotation COMPLETED delivery becomes Active (VERIFIED)
  const postRotationDeliveryAt = new Date(Date.parse(rotatedConfig.configuredAt!) + 45_000).toISOString();
  const activeAfterRotation = deriveWebhookIntegrationStatus({
    projectKey: 'LEG',
    nowMs: Date.parse(rotatedConfig.configuredAt!) + 60_000,
    webhookInfo: { ...rotatedConfig, url: 'https://example.atlassian.net/x1/hook' },
    auditEvents: [
      {
        id: 'evt-leg-ok',
        lot_id: 'lot-leg-1',
        actor_account_id: 'ci-sbom-webhook',
        action_type: 'SBOM_INGESTED',
        detail: 'Ingested Express 4.19.2',
        created_at: postRotationDeliveryAt,
      },
    ],
  });
  assert.equal(activeAfterRotation.state, 'VERIFIED');
  assert.equal(activeAfterRotation.badgeLabel, 'Active');
  assert.equal(activeAfterRotation.lastVerifiedAt, postRotationDeliveryAt);
});

test('Scan history navigation: View SBOM scan history targets SBOM documents card safely', () => {
  const vulnSrc = readUiSource('components/VulnerabilityPolicyPanel.tsx');
  const appSrc = readUiSource('App.tsx');
  const mcpSrc = readUiSource('components/McpConsolePanel.tsx');

  // 1. Empty findings CTA communicates exact SBOM destination and delegates to onOpenScanHistory
  assert.match(vulnSrc, /onClick=\{onOpenScanHistory\}/);
  assert.match(vulnSrc, /View SBOM scan history/);

  // 2. App.tsx hands off a dedicated SBOM_DOCUMENTS focus request while keeping default Activity navigation unchanged
  assert.match(appSrc, /function openActivityTab\(filter = '', focusTarget: 'SBOM_DOCUMENTS' \| null = null\)/);
  assert.match(appSrc, /openActivityTab\('', 'SBOM_DOCUMENTS'\)/);
  assert.match(appSrc, /focusTarget=\{activityFocusTarget\}/);
  assert.match(appSrc, /focusTargetToken=\{activityFocusToken\}/);
  assert.match(appSrc, /onConsumeFocusTarget=\{\(\) => setActivityFocusTarget\(null\)\}/);

  // 3. McpConsolePanel exposes a stable SBOM documents target, respects reduced motion, guards unmounted refs, and keeps integrations intact
  assert.match(mcpSrc, /id="rt-sbom-documents-card"/);
  assert.match(mcpSrc, /ref=\{sbomDocumentsCardRef\}/);
  assert.match(mcpSrc, /ref=\{sbomDocumentsHeadingRef\}/);
  assert.match(mcpSrc, /if \(focusTarget !== 'SBOM_DOCUMENTS'\) return;/);
  assert.match(mcpSrc, /if \(!card\) return;/);
  assert.match(mcpSrc, /typeof section\.scrollIntoView === 'function'/);
  assert.match(mcpSrc, /prefers-reduced-motion: reduce/);
  assert.match(mcpSrc, /id="rt-integrations-card"/);
  assert.match(mcpSrc, /scrollSectionIntoView\(integrationsCardRef\.current, focusEl\)/);
});
