import type {
  AdvisoryRecord,
  AuditEventRow,
  ComponentLot,
  LinkedArtifact,
  LotEdge,
  PackageFindingRecord,
  PackageIdentityRecord,
  SbomDocumentRecord,
  WorkflowGateStatus,
} from '../types';
import { formatPackageDisplayName } from './editorialFormat';

export type TabKey = 'GRAPH' | 'MATRIX' | 'VULNS' | 'SIMULATOR' | 'TWG' | 'AUDIT';
export type WorkspaceKey = 'RELEASES' | 'SECURITY' | 'ACTIVITY';
export type ReleaseSubView = 'OVERVIEW' | 'PORTFOLIO' | 'SIMULATOR' | 'OWNER';

export interface WorkspaceTopNavItem {
  workspace: WorkspaceKey;
  defaultTab: TabKey;
  label: string;
  description: string;
}

export const PRIMARY_WORKSPACES: ReadonlyArray<WorkspaceTopNavItem> = [
  {
    workspace: 'RELEASES',
    defaultTab: 'GRAPH',
    label: 'Releases',
    description: 'Check release readiness, inspect affected packages and services, and take gate actions.',
  },
  {
    workspace: 'SECURITY',
    defaultTab: 'VULNS',
    label: 'Security & policy',
    description: 'Triage security findings and configure Jira release blocking rules.',
  },
  {
    workspace: 'ACTIVITY',
    defaultTab: 'AUDIT',
    label: 'Activity & setup',
    description: 'Review SBOM imports, audit trail, and workspace integrations.',
  },
];

export function resolveWorkspaceForTab(tab: TabKey): WorkspaceKey {
  if (tab === 'VULNS') return 'SECURITY';
  if (tab === 'AUDIT') return 'ACTIVITY';
  return 'RELEASES';
}

export function resolveReleaseSubView(tab: TabKey): ReleaseSubView {
  if (tab === 'MATRIX') return 'PORTFOLIO';
  if (tab === 'SIMULATOR') return 'SIMULATOR';
  if (tab === 'TWG') return 'OWNER';
  return 'OVERVIEW';
}

export type NavGroupKey = 'GOVERNANCE' | 'OPERATIONS';

export interface WorkspaceNavItem {
  tab: TabKey;
  group: NavGroupKey;
  label: string;
  pageTitle: string;
  pageSubtitle: string;
  guidanceText: string;
}

export const WORKSPACE_NAV_GROUP_LABELS: Record<NavGroupKey, string> = {
  GOVERNANCE: 'Release governance',
  OPERATIONS: 'Response & audit',
};

export const WORKSPACE_NAV_ITEMS: ReadonlyArray<WorkspaceNavItem> = [
  {
    tab: 'GRAPH',
    group: 'GOVERNANCE',
    label: 'Dependency Map',
    pageTitle: 'Release overview',
    pageSubtitle: 'Understand what is happening, which services are affected, and what to do next.',
    guidanceText: 'Review the release decision below or expand the dependency graph for full service lineage.',
  },
  {
    tab: 'MATRIX',
    group: 'GOVERNANCE',
    label: 'Packages & SBOMs',
    pageTitle: 'Package releases & SBOM imports',
    pageSubtitle: 'Manage release readiness, connect Jira work items, and review imported package lists.',
    guidanceText: 'Select a release to check affected services and technical provenance, or hold up to 10 releases together.',
  },
  {
    tab: 'VULNS',
    group: 'GOVERNANCE',
    label: 'Findings & Policy',
    pageTitle: 'Security issues & release policy',
    pageSubtitle: 'Review issues affecting your packages, record decisions, and adjust Jira release blocking rules.',
    guidanceText: 'Focus on items needing review first; open policy settings below when you want Jira gates to block transitions.',
  },
  {
    tab: 'SIMULATOR',
    group: 'OPERATIONS',
    label: 'Mitigation Simulator',
    pageTitle: 'Fix options',
    pageSubtitle: 'Compare holding deployments, switching to a verified backup source, or delaying updates.',
    guidanceText: 'Use the side-by-side comparison to pick the lowest-impact option, then refine assumptions if needed.',
  },
  {
    tab: 'TWG',
    group: 'OPERATIONS',
    label: 'Owners & Escalation',
    pageTitle: 'Owners & next steps',
    pageSubtitle: 'See who is responsible, check pending work, and assign a lead in Jira.',
    guidanceText: 'Assign an engineer to linked Jira work items or create follow-up tasks to track remediation.',
  },
  {
    tab: 'AUDIT',
    group: 'OPERATIONS',
    label: 'Audit & Integrations',
    pageTitle: 'Activity log & integrations',
    pageSubtitle: 'Review what changed, who acted, and when — with integrations tucked below.',
    guidanceText: 'Records stay visible first; open settings below for webhooks or tool previews.',
  },
];

const TAB_PARAM_ALIASES: Record<string, TabKey> = {
  GRAPH: 'GRAPH',
  MATRIX: 'MATRIX',
  PACKAGES: 'MATRIX',
  SBOMS: 'MATRIX',
  VULNS: 'VULNS',
  FINDINGS: 'VULNS',
  POLICY: 'VULNS',
  SIMULATOR: 'SIMULATOR',
  TWG: 'TWG',
  OWNERS: 'TWG',
  AUDIT: 'AUDIT',
};

/**
 * Resolves URL ?tab= query parameters while keeping legacy links (?tab=MATRIX, ?tab=TWG) working.
 */
export function normalizeTabParam(raw?: string | null): TabKey {
  if (!raw) return 'GRAPH';
  const key = raw.trim().toUpperCase();
  return TAB_PARAM_ALIASES[key] ?? 'GRAPH';
}

export function getNavItemMeta(tab: TabKey): WorkspaceNavItem {
  return WORKSPACE_NAV_ITEMS.find((item) => item.tab === tab) ?? WORKSPACE_NAV_ITEMS[0];
}

export interface ContextualHoldAction {
  targetStatus: 'QUARANTINED' | 'CLEARED';
  label: 'Place on Hold' | 'Release Hold';
  tone: 'danger' | 'success';
}

/**
 * Returns only the hold action appropriate for the release's current status.
 */
export function getContextualHoldAction(status?: ComponentLot['status'] | null): ContextualHoldAction {
  if (status === 'QUARANTINED') {
    return {
      targetStatus: 'CLEARED',
      label: 'Release Hold',
      tone: 'success',
    };
  }
  return {
    targetStatus: 'QUARANTINED',
    label: 'Place on Hold',
    tone: 'danger',
  };
}

/**
 * Produces an honest workspace refresh label without implying a live streaming telemetry feed.
 */
export function formatSyncChipLabel(lastSyncedAt: string, projectKey?: string): string {
  const trimmed = lastSyncedAt.trim();
  if (trimmed) {
    return `Synced ${trimmed}`;
  }
  if (projectKey && projectKey !== 'GLOBAL') {
    return `Project ${projectKey}`;
  }
  return 'Workspace ready';
}

const READINESS_STEP_LABELS: Record<string, string> = {
  D1: '1. Assign owner',
  D2: '2. Link service',
  D3: '3. Set gate status',
  'D4-D8': '4. Publish report',
};

export function formatReadinessStepLabel(gate: string, fallback: string): string {
  return READINESS_STEP_LABELS[gate] ?? fallback;
}

export function formatIdentityKindLabel(kind?: PackageIdentityRecord['identityKind']): string {
  if (kind === 'PURL') return 'Verified PURL';
  if (kind === 'LEGACY_COMPONENT') return 'Manual component (no PURL)';
  return 'Manual package entry';
}

export const ISSUE_PANEL_GATE_SCOPE_NOTE =
  'Evaluates the linked package gate in this panel. Automatic Jira transition blocking requires binding RecallTwin Release Gate Validator in a company-managed (classic) workflow.';

export interface ReleaseVerdictSummary {
  tone: 'BLOCKED' | 'REVIEW' | 'CLEARED';
  badgeClass: 'rt-badge-QUARANTINED' | 'rt-badge-AT_RISK' | 'rt-badge-CLEARED';
  label: string;
  canProceed: boolean;
  headline: string;
  blockerText: string;
}

/**
 * Computes a single consistent ship/hold verdict for a release across list and detail views.
 */
export function resolveReleaseVerdict(params: {
  status?: ComponentLot['status'];
  openFindingsCount: number;
  affectedCount: number;
  unknownCount: number;
  truncated?: boolean;
  truncationReason?: string;
  policyMode?: 'ADVISORY_WARNING' | 'ENFORCE_POLICY' | null;
  policyCorrupt?: boolean;
  blockingSeverities?: ReadonlyArray<string>;
  matchesBlockingPolicy?: boolean;
}): ReleaseVerdictSummary {
  const status = params.status ?? 'AT_RISK';
  if (status === 'QUARANTINED') {
    return {
      tone: 'BLOCKED',
      badgeClass: 'rt-badge-QUARANTINED',
      label: formatHealthBadgeLabel('QUARANTINED'),
      canProceed: false,
      headline: 'Blocked — manual release hold active',
      blockerText:
        params.openFindingsCount > 0
          ? `Linked Jira checks stay blocked while this hold is active (${params.openFindingsCount} open security ${params.openFindingsCount === 1 ? 'finding' : 'findings'}).`
          : 'Linked Jira release checks are blocked until this hold is lifted.',
    };
  }
  if (params.policyCorrupt) {
    return {
      tone: 'BLOCKED',
      badgeClass: 'rt-badge-QUARANTINED',
      label: 'Blocked · Policy error',
      canProceed: false,
      headline: 'Blocked — release policy requires recovery',
      blockerText:
        'Stored vulnerability policy could not be parsed. Jira release gates fail closed until an administrator saves a valid policy.',
    };
  }
  if (params.truncated) {
    return {
      tone: 'BLOCKED',
      badgeClass: 'rt-badge-QUARANTINED',
      label: 'Blocked · Trace incomplete',
      canProceed: false,
      headline: 'Blocked — dependency trace stopped at traversal limit',
      blockerText:
        params.truncationReason ?? 'Dependency traversal stopped early; Jira gates fail closed until lineage is verified.',
    };
  }
  if (params.matchesBlockingPolicy) {
    return {
      tone: 'BLOCKED',
      badgeClass: 'rt-badge-QUARANTINED',
      label: 'Blocked by policy',
      canProceed: false,
      headline: 'Blocked — open security findings match Block releases policy',
      blockerText: `${params.affectedCount} confirmed affecting and ${params.unknownCount} unconfirmed security finding(s) require triage before proceeding.`,
    };
  }
  if (status === 'AT_RISK' || params.openFindingsCount > 0) {
    return {
      tone: 'REVIEW',
      badgeClass: 'rt-badge-AT_RISK',
      label: status === 'AT_RISK' ? formatHealthBadgeLabel('AT_RISK') : 'Needs review',
      canProceed: true,
      headline:
        status === 'AT_RISK'
          ? 'Review recommended — flagged for review'
          : `Ready to proceed with ${params.openFindingsCount} warning ${params.openFindingsCount === 1 ? 'notice' : 'notices'}`,
      blockerText:
        params.openFindingsCount > 0
          ? `${params.affectedCount} affecting · ${params.unknownCount} unconfirmed under ${params.policyMode === 'ENFORCE_POLICY' ? 'Block releases' : 'Warn only'} policy.`
          : 'Review downstream impact and source verification before confirming final release.',
    };
  }
  return {
    tone: 'CLEARED',
    badgeClass: 'rt-badge-CLEARED',
    label: 'Ready',
    canProceed: true,
    headline: 'Ready to ship — no active holds or open security blockers',
    blockerText: 'Release checks pass with zero active holds or open vulnerabilities recorded.',
  };
}

export const MCP_LOCAL_PREVIEW_NOTE =
  'Local UI preview: executes tool handlers directly via the Command Center resolver. External MCP clients (OAuth 2.1) and Rovo Chat require Atlassian site admin enablement and org Rovo availability.';

export interface ScopedLinkedJiraIssue {
  externalKey: string;
  title: string;
  status?: string;
  ownerName?: string;
}

/**
 * Extracts an assigned owner name for a specific Jira issue key from SME_ASSIGNED audit entries.
 */
export function parseAssignedOwnerFromAuditDetail(detail: string, issueKey: string): string | undefined {
  const match = detail.match(/^Assigned\s+(.+?)\s+to\s+([A-Z][A-Z0-9_]{1,15}-\d{1,8})(?:\s|\(|$)/);
  if (!match) return undefined;
  return match[2].toUpperCase() === issueKey.trim().toUpperCase() ? match[1].trim() || undefined : undefined;
}

/**
 * Resolves Jira work items connected specifically to the selected package release so other
 * releases' Jira tickets and owners never bleed across releases.
 */
export function getScopedLinkedJiraIssues(params: {
  lotId: string;
  lotCode?: string;
  edges: ReadonlyArray<Pick<LotEdge, 'sourceId' | 'targetId' | 'relation'>>;
  artifacts: ReadonlyArray<Pick<LinkedArtifact, 'id' | 'kind' | 'externalKey' | 'title' | 'status' | 'ownerName'>>;
  auditEvents?: ReadonlyArray<Pick<AuditEventRow, 'lot_id' | 'action_type' | 'detail'>>;
}): ScopedLinkedJiraIssue[] {
  if (!params.lotId) return [];
  const jiraById = new Map(
    params.artifacts.filter((a) => a.kind === 'JIRA_ISSUE').map((a) => [a.id, a]),
  );
  const issues: ScopedLinkedJiraIssue[] = [];
  const seenKeys = new Set<string>();

  for (const edge of params.edges) {
    if (edge.relation !== 'TRACKED_IN_JIRA' || edge.sourceId !== params.lotId) continue;
    const art = jiraById.get(edge.targetId);
    if (!art || seenKeys.has(art.externalKey)) continue;
    seenKeys.add(art.externalKey);

    let ownerName = art.ownerName?.trim() ? art.ownerName.trim() : undefined;
    if (!ownerName && params.auditEvents) {
      for (const evt of params.auditEvents) {
        if (evt.action_type !== 'SME_ASSIGNED') continue;
        if (evt.lot_id !== params.lotId && (!params.lotCode || evt.lot_id !== params.lotCode)) continue;
        const parsed = parseAssignedOwnerFromAuditDetail(evt.detail, art.externalKey);
        if (parsed) {
          ownerName = parsed;
          break;
        }
      }
    }

    issues.push({
      externalKey: art.externalKey,
      title: art.title,
      status: art.status,
      ...(ownerName ? { ownerName } : {}),
    });
  }

  return issues;
}

export interface LinkedJiraOverflowSummary {
  primary: ScopedLinkedJiraIssue | null;
  extraCount: number;
  allIssues: ReadonlyArray<ScopedLinkedJiraIssue>;
}

/**
 * Summarizes scoped linked Jira issues for compact table display (primary badge + +N overflow).
 */
export function formatLinkedJiraOverflow(
  issues: ReadonlyArray<ScopedLinkedJiraIssue>,
): LinkedJiraOverflowSummary {
  return {
    primary: issues[0] ?? null,
    extraCount: Math.max(0, issues.length - 1),
    allIssues: issues,
  };
}

export const STACKED_MASTER_DETAIL_MAX_WIDTH = 1080;

export function isStackedMasterDetailViewport(viewportWidth: number): boolean {
  return Number.isFinite(viewportWidth) && viewportWidth <= STACKED_MASTER_DETAIL_MAX_WIDTH;
}

export interface OwnerAssignmentViewState {
  hasLinkedIssues: boolean;
  canAssign: boolean;
  unavailableReason: string | null;
}

/**
 * Explains why Jira owner assignment is unavailable when no Jira issue is linked yet.
 */
export function resolveOwnerAssignmentState(params: {
  linkedIssueCount: number;
  rankedSmesCount: number;
}): OwnerAssignmentViewState {
  if (params.linkedIssueCount <= 0) {
    return {
      hasLinkedIssues: false,
      canAssign: false,
      unavailableReason: 'Link or create a Jira issue first so RecallTwin can assign an owner in Jira.',
    };
  }
  if (params.rankedSmesCount <= 0) {
    return {
      hasLinkedIssues: true,
      canAssign: false,
      unavailableReason: 'No Jira project assignees loaded yet. Open the linked Jira issue to assign an owner directly.',
    };
  }
  return {
    hasLinkedIssues: true,
    canAssign: true,
    unavailableReason: null,
  };
}

/**
 * Formats deployment counts grammatically and flags the 1-unit / $1 SBOM ingestion default.
 */
export function formatTrackedDeployments(unitCount: number, unitCostUsd?: number): string {
  const safeCount = Number.isFinite(unitCount) ? Math.max(0, Math.round(unitCount)) : 0;
  const noun = safeCount === 1 ? 'tracked deployment' : 'tracked deployments';
  if (safeCount === 1 && unitCostUsd === 1) {
    return `1 tracked deployment (default estimate)`;
  }
  return `${safeCount.toLocaleString()} ${noun}`;
}

export type ReleaseHealthFilter = 'ALL' | 'QUARANTINED' | 'AT_RISK' | 'CLEARED';

export interface ReleaseHealthMeta {
  filter: Exclude<ReleaseHealthFilter, 'ALL'>;
  label: string;
  shortHint: string;
}

export const RELEASE_HEALTH_STATES: ReadonlyArray<ReleaseHealthMeta> = [
  {
    filter: 'QUARANTINED',
    label: 'On hold',
    shortHint: 'Releases held from shipping; linked Jira checks stay blocked until lifted.',
  },
  {
    filter: 'AT_RISK',
    label: 'Needs review',
    shortHint: 'Releases flagged for review or awaiting applicability confirmation.',
  },
  {
    filter: 'CLEARED',
    label: 'Ready',
    shortHint: 'Verified releases with no active manual holds.',
  },
];

export function formatHealthBadgeLabel(status: ComponentLot['status']): string {
  if (status === 'QUARANTINED') return 'On hold';
  if (status === 'AT_RISK') return 'Needs review';
  return 'Ready';
}

export type CommandPaletteCategory = 'RELEASE' | 'FINDING' | 'ACTION';

export interface CommandPaletteItem {
  id: string;
  category: CommandPaletteCategory;
  title: string;
  subtitle: string;
  keywords: string;
  lotId?: string;
  findingId?: string;
  severity?: AdvisoryRecord['primarySeverity'];
  actionId?: 'DEPENDENCY_GRAPH' | 'COMPARE_OPTIONS' | 'CREATE_JIRA_TASK' | 'VIEW_AUDIT_LOG' | 'IMPORT_SBOM';
  disabled?: boolean;
  disabledReason?: string;
}

export function buildCommandPaletteItems(params: {
  lots: ReadonlyArray<ComponentLot>;
  packageIdentities: ReadonlyArray<PackageIdentityRecord>;
  advisories: ReadonlyArray<AdvisoryRecord>;
  findings: ReadonlyArray<PackageFindingRecord>;
  activeLotId?: string;
  activeLotLabel?: string;
  projectKey?: string;
  hasBlast?: boolean;
}): CommandPaletteItem[] {
  const identityByLot = new Map(params.packageIdentities.map((p) => [p.lotId, p]));
  const advById = new Map(params.advisories.map((a) => [a.id, a]));
  const lotById = new Map(params.lots.map((l) => [l.id, l]));
  const items: CommandPaletteItem[] = [];

  if (params.activeLotId && params.activeLotLabel) {
    const canCreateTasks = Boolean(params.projectKey && params.projectKey !== 'GLOBAL');
    items.push(
      {
        id: `action-graph-${params.activeLotId}`,
        category: 'ACTION',
        title: `Open Dependencies for ${params.activeLotLabel}`,
        subtitle: params.hasBlast
          ? 'Inspect upstream packages, downstream services, and Jira links'
          : 'Graph unavailable until release relationships finish loading',
        keywords: `dependencies dependency graph map lineage ${params.activeLotLabel}`,
        actionId: 'DEPENDENCY_GRAPH',
        disabled: !params.hasBlast,
        disabledReason: 'Graph unavailable',
      },
      {
        id: `action-sim-${params.activeLotId}`,
        category: 'ACTION',
        title: `View Fix options for ${params.activeLotLabel}`,
        subtitle: 'Compare backup switch vs hold vs delayed update',
        keywords: `fix options compare simulator cost downtime ${params.activeLotLabel}`,
        actionId: 'COMPARE_OPTIONS',
        disabled: !params.hasBlast,
        disabledReason: 'Simulation unavailable',
      },
      {
        id: `action-jira-${params.activeLotId}`,
        category: 'ACTION',
        title: `Create Jira tasks for ${params.activeLotLabel}`,
        subtitle: canCreateTasks
          ? `Create 3 follow-up tasks in ${params.projectKey}`
          : 'Requires an active Jira project context',
        keywords: `create jira task plan ${params.activeLotLabel} ${params.projectKey ?? ''}`,
        actionId: 'CREATE_JIRA_TASK',
        disabled: !canCreateTasks,
        disabledReason: 'Open inside a Jira project to create tasks',
      },
      {
        id: `action-audit-${params.activeLotId}`,
        category: 'ACTION',
        title: `View audit log for ${params.activeLotLabel}`,
        subtitle: 'Inspect holds, SBOM imports, policy saves, and Jira events',
        keywords: `audit log history events activity ${params.activeLotLabel}`,
        actionId: 'VIEW_AUDIT_LOG',
      },
    );
  }

  items.push({
    id: 'action-import-sbom',
    category: 'ACTION',
    title: 'Import SBOM',
    subtitle: 'Upload or paste CycloneDX 1.4-1.6 JSON packages and advisories',
    keywords: 'import sbom cyclonedx upload json package list',
    actionId: 'IMPORT_SBOM',
  });

  for (const lot of params.lots.slice(0, 40)) {
    const pkg = identityByLot.get(lot.id);
    const label = formatPackageDisplayName(lot, pkg);
    const statusWord =
      lot.status === 'QUARANTINED' ? 'On hold' : lot.status === 'AT_RISK' ? 'Needs review' : 'Ready';
    items.push({
      id: `lot-${lot.id}`,
      category: 'RELEASE',
      title: label,
      subtitle: `${statusWord} · ${lot.lotCode}${pkg?.canonicalPurl ? ` · ${pkg.canonicalPurl}` : ''}`,
      keywords: `${label} ${lot.lotCode} ${lot.partNumber} ${lot.partName} ${lot.firmwareVersion ?? ''} ${pkg?.canonicalPurl ?? ''} ${statusWord}`,
      lotId: lot.id,
    });
  }

  for (const finding of params.findings.slice(0, 60)) {
    const adv = advById.get(finding.advisoryId);
    const lot = lotById.get(finding.lotId);
    const pkg = lot ? identityByLot.get(lot.id) : undefined;
    const pkgLabel = lot ? formatPackageDisplayName(lot, pkg) : finding.lotId;
    const sev = adv?.primarySeverity ?? 'UNKNOWN';
    const cve = adv?.primaryId ?? finding.advisoryId;
    items.push({
      id: `finding-${finding.id}`,
      category: 'FINDING',
      title: `${cve} · ${pkgLabel}`,
      subtitle: `${sev} · ${finding.applicabilityStatus}${finding.fixedVersion ? ` · Fix ${finding.fixedVersion}` : ''}`,
      keywords: `${cve} ${pkgLabel} ${sev} ${finding.applicabilityStatus} ${adv?.summary ?? ''} ${finding.fixedVersion ?? ''} ${finding.recommendedUpgrade ?? ''}`,
      findingId: finding.id,
      lotId: finding.lotId,
      severity: sev,
    });
  }

  return items;
}

export function filterCommandPaletteItems(
  items: ReadonlyArray<CommandPaletteItem>,
  query: string,
): CommandPaletteItem[] {
  const q = query.trim().toLowerCase();
  if (!q) return items.slice(0, 14);
  const terms = q.split(/\s+/).filter(Boolean);
  return items
    .filter((item) => {
      const hay = `${item.title} ${item.subtitle} ${item.keywords}`.toLowerCase();
      return terms.every((t) => hay.includes(t));
    })
    .slice(0, 18);
}

export interface CreateReleaseDraft {
  packageName: string;
  version?: string;
  status: 'AT_RISK' | 'QUARANTINED' | 'CLEARED';
  issueKey?: string;
  autoCreateIssue?: boolean;
  releaseCode?: string;
  displayName?: string;
  purl?: string;
  unitCount?: string;
  unitCostUsd?: string;
  useNewSupplier: boolean;
  supplierId?: string;
  newSupplierName?: string;
  newSupplierRegion?: string;
  useNewAssembly: boolean;
  assemblyId?: string;
  newAssemblyName?: string;
  newAssemblyStandard?: 'PCI_DSS_4_0' | 'SOC2_TYPE_II' | 'ISO_27001';
  newAssemblySlaPerDay?: string;
  qaNote?: string;
}

export interface CreateReleaseSubmissionPayload {
  lotCode: string;
  partNumber: string;
  partName: string;
  purl?: string;
  firmwareVersion?: string;
  status: 'AT_RISK' | 'QUARANTINED' | 'CLEARED';
  unitCount: number;
  unitCostUsd: number;
  supplierId?: string;
  newSupplierName?: string;
  newSupplierRegion?: string;
  assemblyId?: string;
  newAssemblyName?: string;
  newAssemblyStandard?: 'PCI_DSS_4_0' | 'SOC2_TYPE_II' | 'ISO_27001' | 'FDA_21_CFR_820' | 'ISO_26262' | 'AS9100';
  newAssemblySlaPerDay?: number;
  issueKey?: string;
  autoCreateCapa?: boolean;
  qaNote?: string;
}

export type CreateReleaseValidationResult =
  | { ok: true; payload: CreateReleaseSubmissionPayload }
  | { ok: false; error: string; revealAdvanced: boolean };

/**
 * Builds a valid backend release code slug when the user leaves the advanced Release ID field blank.
 */
export function deriveDefaultReleaseCode(packageName: string, version?: string): string {
  const pkgSlug = packageName
    .trim()
    .toUpperCase()
    .replace(/[^A-Z0-9_.:-]+/g, '-')
    .replace(/^-+|-+$/g, '');
  const verSlug = (version ?? '')
    .trim()
    .toUpperCase()
    .replace(/[^A-Z0-9_.:-]+/g, '-')
    .replace(/^-+|-+$/g, '');
  const base = [pkgSlug || 'PACKAGE', verSlug].filter(Boolean).join('-');
  const candidate = `REL-${base}`.slice(0, 48).replace(/-+$/g, '');
  return /^[A-Za-z0-9_.:-]{1,48}$/.test(candidate) ? candidate : `REL-${Date.now().toString(36).toUpperCase()}`;
}

/**
 * Validates simplified + Add release inputs and preserves strict numeric/PURL/Jira constraints.
 */
export function buildCreateReleaseSubmission(
  draft: CreateReleaseDraft,
  options: { hasExistingSuppliers: boolean },
): CreateReleaseValidationResult {
  const packageName = draft.packageName.trim();
  if (!packageName) {
    return { ok: false, error: 'Package name is required.', revealAdvanced: false };
  }
  if (packageName.length > 48) {
    return { ok: false, error: 'Package name must be 48 characters or fewer.', revealAdvanced: false };
  }

  const version = (draft.version ?? '').trim();
  if (version.length > 48) {
    return { ok: false, error: 'Version must be 48 characters or fewer.', revealAdvanced: false };
  }

  const rawIssueKey = (draft.issueKey ?? '').trim().toUpperCase();
  if (rawIssueKey && !/^[A-Z][A-Z0-9_]{1,15}-\d{1,8}$/.test(rawIssueKey)) {
    return {
      ok: false,
      error: 'Jira issue key must match PROJECT-123 format (e.g. KAN-9).',
      revealAdvanced: false,
    };
  }

  const manualCode = (draft.releaseCode ?? '').trim();
  if (manualCode && !/^[A-Za-z0-9_.:-]{1,48}$/.test(manualCode)) {
    return {
      ok: false,
      error: 'Release ID may only include letters, numbers, hyphens, underscores, dots, or colons.',
      revealAdvanced: true,
    };
  }
  const lotCode = manualCode || deriveDefaultReleaseCode(packageName, version);
  const partName = (draft.displayName ?? '').trim() || packageName;
  if (partName.length > 120) {
    return { ok: false, error: 'Display name must be 120 characters or fewer.', revealAdvanced: true };
  }

  const trimmedPurl = (draft.purl ?? '').trim();
  if (trimmedPurl && !trimmedPurl.startsWith('pkg:')) {
    return {
      ok: false,
      error: 'Package URL / PURL must start with "pkg:" (e.g. pkg:npm/%40core/rate-limiter@2.1.0).',
      revealAdvanced: true,
    };
  }

  const rawUnits = (draft.unitCount ?? '').trim();
  const rawCost = (draft.unitCostUsd ?? '').trim();
  let unitCount = 1;
  let unitCostUsd = 1;
  if (rawUnits.length > 0 || rawCost.length > 0) {
    const parsedUnits = Number(rawUnits);
    if (!rawUnits || !Number.isFinite(parsedUnits) || !Number.isInteger(parsedUnits) || parsedUnits <= 0 || parsedUnits > 1_000_000) {
      return {
        ok: false,
        error: 'Tracked deployments must be a positive whole number up to 1,000,000.',
        revealAdvanced: true,
      };
    }
    const parsedCost = Number(rawCost);
    if (!rawCost || !Number.isFinite(parsedCost) || parsedCost <= 0 || parsedCost > 1_000_000) {
      return {
        ok: false,
        error: 'Per-unit estimate (USD) must be a positive number up to 1,000,000.',
        revealAdvanced: true,
      };
    }
    unitCount = parsedUnits;
    unitCostUsd = Math.round(parsedCost * 100) / 100;
  }

  let supplierId: string | undefined;
  let newSupplierName: string | undefined;
  let newSupplierRegion: string | undefined;
  if (draft.useNewSupplier) {
    const supName = (draft.newSupplierName ?? '').trim();
    if (!supName) {
      return { ok: false, error: 'Registry or source name is required when adding a new source.', revealAdvanced: true };
    }
    newSupplierName = supName;
    newSupplierRegion = (draft.newSupplierRegion ?? '').trim() || undefined;
  } else if (options.hasExistingSuppliers && draft.supplierId) {
    supplierId = draft.supplierId;
  } else {
    newSupplierName = 'Manual package entry';
  }

  let assemblyId: string | undefined;
  let newAssemblyName: string | undefined;
  let newAssemblyStandard: CreateReleaseDraft['newAssemblyStandard'];
  let newAssemblySlaPerDay: number | undefined;
  if (draft.useNewAssembly) {
    const asmName = (draft.newAssemblyName ?? '').trim();
    if (asmName) {
      const rawSla = (draft.newAssemblySlaPerDay ?? '').trim();
      const parsedSla = Number(rawSla);
      if (!rawSla || !Number.isFinite(parsedSla) || parsedSla < 1 || parsedSla > 500_000) {
        return {
          ok: false,
          error: 'Daily SLA penalty must be a positive number between $1 and $500,000.',
          revealAdvanced: true,
        };
      }
      newAssemblyName = asmName;
      newAssemblyStandard = draft.newAssemblyStandard ?? 'PCI_DSS_4_0';
      newAssemblySlaPerDay = Math.round(parsedSla * 100) / 100;
    }
  } else if (draft.assemblyId) {
    assemblyId = draft.assemblyId;
  }

  return {
    ok: true,
    payload: {
      lotCode,
      partNumber: packageName,
      partName,
      purl: trimmedPurl || undefined,
      firmwareVersion: version || undefined,
      status: draft.status,
      unitCount,
      unitCostUsd,
      supplierId,
      newSupplierName,
      newSupplierRegion,
      assemblyId,
      newAssemblyName,
      newAssemblyStandard,
      newAssemblySlaPerDay,
      issueKey: rawIssueKey || undefined,
      autoCreateCapa: !rawIssueKey && Boolean(draft.autoCreateIssue),
      qaNote: (draft.qaNote ?? '').trim() || undefined,
    },
  };
}

export const INTEGRATION_VERIFICATION_MAX_AGE_MS = 14 * 24 * 60 * 60 * 1000;
const CLOCK_SKEW_TOLERANCE_MS = 5 * 60 * 1000;

export type IntegrationBadgeTone = 'CLEARED' | 'INFO' | 'AT_RISK' | 'NEUTRAL';

export interface JiraIntegrationStatusView {
  issuePanel: {
    connected: boolean;
    badgeLabel: 'Connected' | 'Unavailable';
    tone: 'INFO' | 'NEUTRAL';
    linkedIssueCount: number;
    summary: string;
  };
  workflowBlocking: {
    active: boolean;
    badgeLabel: 'Active' | 'Not active' | 'Not verified' | 'Not recently verified';
    tone: 'CLEARED' | 'AT_RISK' | 'NEUTRAL';
    summary: string;
    limitationNote: string | null;
    lastVerifiedAt: string | null;
  };
}

export interface WebhookIntegrationStatusView {
  state: 'LOADING' | 'UNAVAILABLE' | 'NOT_CONFIGURED' | 'SETUP_REQUIRED' | 'PENDING_DEPLOY' | 'CONFIGURED' | 'VERIFIED';
  badgeLabel: string;
  tone: IntegrationBadgeTone;
  summary: string;
  hasUrl: boolean;
  hasSecret: boolean;
  lastVerifiedAt: string | null;
}

interface TimestampedIso {
  iso: string;
  ms: number;
}

function parseValidTimestamp(candidate: string | undefined | null, nowMs: number): number | null {
  if (!candidate || typeof candidate !== 'string') return null;
  const ms = Date.parse(candidate);
  if (Number.isNaN(ms) || ms > nowMs + CLOCK_SKEW_TOLERANCE_MS) return null;
  return ms;
}

function pickLatestTimestampEntry(
  candidates: Array<string | undefined | null>,
  nowMs: number,
): TimestampedIso | null {
  let best: TimestampedIso | null = null;
  for (const candidate of candidates) {
    const ms = parseValidTimestamp(candidate, nowMs);
    if (ms !== null && (best === null || ms > best.ms)) {
      best = { iso: candidate!, ms };
    }
  }
  return best;
}

function extractGateEventIssueProjectKey(detail: string): string | null {
  const m = /(?:cleared for|transition on)\s+([A-Z][A-Z0-9_]{0,19})-\d+/i.exec(detail);
  return m ? m[1].toUpperCase() : null;
}

function referencesForeignProject(detail: string | undefined, scope: string): boolean {
  if (!detail || !scope || scope === 'GLOBAL') return false;
  const detailProject = extractGateEventIssueProjectKey(detail);
  return Boolean(detailProject && detailProject !== scope.toUpperCase());
}

/**
 * Separates Jira Issue Panel presence from authoritative runtime workflow blocking evidence.
 */
export function deriveJiraIntegrationStatuses(input: {
  projectKey?: string;
  workflowGateStatus?: WorkflowGateStatus;
  artifacts?: LinkedArtifact[];
  auditEvents?: AuditEventRow[];
  nowMs?: number;
}): JiraIntegrationStatusView {
  const nowMs = input.nowMs ?? Date.now();
  const scope = (input.projectKey ?? '').trim();
  const upperScope = scope.toUpperCase();
  const hasRealProject = Boolean(scope && upperScope !== 'GLOBAL');
  const accessible = Boolean(hasRealProject && input.workflowGateStatus?.projectAccessible);
  const linkedIssueKeys = new Set(
    (input.artifacts ?? [])
      .filter((a) => a.kind === 'JIRA_ISSUE' && Boolean(a.externalKey?.trim()))
      .map((a) => a.externalKey.trim().toUpperCase()),
  );
  const linkedIssueCount = linkedIssueKeys.size;

  const issuePanel = accessible
    ? {
        connected: true,
        badgeLabel: 'Connected' as const,
        tone: 'INFO' as const,
        linkedIssueCount,
        summary:
          linkedIssueCount > 0
            ? `Shows release verdicts on ${scope} Jira issues (${linkedIssueCount} linked ${linkedIssueCount === 1 ? 'issue' : 'issues'}). Does not block transitions on its own.`
            : `Available on ${scope} Jira issues once a release is linked. Does not block transitions on its own.`,
      }
    : {
        connected: false,
        badgeLabel: 'Unavailable' as const,
        tone: 'NEUTRAL' as const,
        linkedIssueCount,
        summary: hasRealProject
          ? `Unable to confirm Jira project permissions for ${scope}.`
          : 'Open RecallTwin inside a Jira project to connect the Issue Panel.',
      };

  const stateCount = input.workflowGateStatus?.statusCount ?? 0;
  const projectStyle = input.workflowGateStatus?.projectStyle ?? 'unknown';

  const gateEvents = hasRealProject
    ? (input.auditEvents ?? []).filter(
        (evt) =>
          (evt.action_type === 'WORKFLOW_GATE_PASSED' || evt.action_type === 'WORKFLOW_GATE_BLOCKED') &&
          !referencesForeignProject(evt.detail, upperScope),
      )
    : [];
  const auditGate = pickLatestTimestampEntry(
    gateEvents.map((e) => e.created_at),
    nowMs,
  );
  const backendGateMs = parseValidTimestamp(input.workflowGateStatus?.lastVerifiedAt, nowMs);
  const backendGate =
    backendGateMs !== null && input.workflowGateStatus?.lastVerifiedAt
      ? { iso: input.workflowGateStatus.lastVerifiedAt, ms: backendGateMs }
      : null;
  const backendReason = input.workflowGateStatus?.verificationReason;
  // When backend explicitly resolved NOT_VERIFIED via its targeted gate/invalidation query,
  // don't let paginated older audit rows override that authoritative verdict.
  const latestGate =
    backendReason === 'NOT_VERIFIED'
      ? null
      : backendGate && (!auditGate || backendGate.ms >= auditGate.ms)
        ? backendGate
        : auditGate;

  const latestInvalidation = pickLatestTimestampEntry(
    (input.auditEvents ?? [])
      .filter(
        (evt) =>
          evt.action_type === 'VULNERABILITY_POLICY_UPDATED' ||
          evt.action_type === 'WORKSPACE_RESET',
      )
      .map((e) => e.created_at),
    nowMs,
  );

  const lastVerifiedAt = latestGate?.iso ?? null;

  if (projectStyle === 'team-managed') {
    return {
      issuePanel,
      workflowBlocking: {
        active: false,
        badgeLabel: 'Not active',
        tone: 'NEUTRAL',
        summary: `Team-managed Jira projects (${scope || 'this project'}) do not support Forge workflow validators.`,
        limitationNote:
          'Automated workflow blocking is unavailable here; release gate checks remain advisory in the Jira Issue Panel.',
        lastVerifiedAt,
      },
    };
  }

  const invalidatedByConfigChange = Boolean(
    backendReason === 'INVALIDATED_BY_CONFIG' ||
      (latestGate && latestInvalidation && latestGate.ms <= latestInvalidation.ms),
  );
  const isRecentGateEvidence = Boolean(
    latestGate &&
      backendReason !== 'STALE_AGE' &&
      nowMs - latestGate.ms <= INTEGRATION_VERIFICATION_MAX_AGE_MS,
  );
  const verifiedCurrent = Boolean(
    accessible &&
      stateCount > 0 &&
      input.workflowGateStatus?.verifiedRuntimeCheck &&
      latestGate &&
      isRecentGateEvidence &&
      !invalidatedByConfigChange,
  );

  if (verifiedCurrent) {
    return {
      issuePanel,
      workflowBlocking: {
        active: true,
        badgeLabel: 'Active',
        tone: 'CLEARED',
        summary: `Recent runtime workflow validator check confirmed across ${stateCount} workflow ${stateCount === 1 ? 'state' : 'states'}.`,
        limitationNote: null,
        lastVerifiedAt,
      },
    };
  }

  if (latestGate) {
    const reasonText = invalidatedByConfigChange
      ? `Release gate configuration changed after the last runtime workflow check for ${scope || 'this project'}.`
      : !isRecentGateEvidence
        ? `Last recorded runtime workflow check for ${scope || 'this project'} is older than 14 days.`
        : `Runtime workflow validator could not be confirmed for the current ${scope || 'project'} configuration.`;
    const guidance =
      projectStyle === 'company-managed'
        ? 'Confirm "RecallTwin Release Gate Validator" is active in Project Settings -> Workflows and run a test transition.'
        : 'Team-managed projects only support Issue Panel checks; company-managed projects require binding the validator in Project Settings -> Workflows and running a test transition.';
    return {
      issuePanel,
      workflowBlocking: {
        active: false,
        badgeLabel: 'Not recently verified',
        tone: 'AT_RISK',
        summary: reasonText,
        limitationNote: guidance,
        lastVerifiedAt,
      },
    };
  }

  if (projectStyle === 'company-managed') {
    return {
      issuePanel,
      workflowBlocking: {
        active: false,
        badgeLabel: 'Not verified',
        tone: 'AT_RISK',
        summary: `No runtime workflow validator execution recorded for ${scope || 'this project'} (${stateCount} workflow ${stateCount === 1 ? 'state' : 'states'} detected).`,
        limitationNote:
          'Add "RecallTwin Release Gate Validator" to a workflow transition in Project Settings -> Workflows and test a ticket move to verify blocking.',
        lastVerifiedAt,
      },
    };
  }

  return {
    issuePanel,
    workflowBlocking: {
      active: false,
      badgeLabel: 'Not verified',
      tone: 'NEUTRAL',
      summary: 'No runtime workflow validator execution recorded yet.',
      limitationNote:
        'Team-managed projects only support advisory Issue Panel checks. Company-managed projects can bind "RecallTwin Release Gate Validator" in Project Settings -> Workflows.',
      lastVerifiedAt,
    },
  };
}

/**
 * Derives truthful CI/CD webhook status from persisted configuration and current runtime evidence.
 */
export function deriveWebhookIntegrationStatus(input: {
  projectKey?: string;
  webhookInfo: {
    url: string | null;
    configured?: boolean;
    configuredAt?: string | null;
    tokenPreview?: string;
    token?: string;
  } | null;
  loading?: boolean;
  loadError?: string | null;
  auditEvents?: AuditEventRow[];
  sbomDocuments?: SbomDocumentRecord[];
  nowMs?: number;
}): WebhookIntegrationStatusView {
  const nowMs = input.nowMs ?? Date.now();
  const scope = (input.projectKey ?? '').trim();
  const upperScope = scope.toUpperCase();
  const displayScope = scope || 'this project';

  const latestDelivery =
    scope && upperScope !== 'GLOBAL'
      ? pickLatestTimestampEntry(
          [
            ...(input.auditEvents ?? [])
              .filter(
                (e) =>
                  e.actor_account_id === 'ci-sbom-webhook' &&
                  !e.action_type.includes('FAIL') &&
                  !e.action_type.includes('PARTIAL') &&
                  !/\b(failed|partial)\b/i.test(e.detail ?? '') &&
                  !referencesForeignProject(e.detail, upperScope),
              )
              .map((e) => e.created_at),
            ...(input.sbomDocuments ?? [])
              .filter(
                (d) =>
                  d.ingestedBy === 'ci-sbom-webhook' &&
                  d.lifecycleState === 'COMPLETED' &&
                  (!d.projectKey || d.projectKey.toUpperCase() === upperScope),
              )
              .map((d) => d.updatedAt || d.createdAt),
          ],
          nowMs,
        )
      : null;

  const lastVerifiedAt = latestDelivery?.iso ?? null;

  if (input.loading && !input.webhookInfo) {
    return {
      state: 'LOADING',
      badgeLabel: 'Checking',
      tone: 'NEUTRAL',
      summary: `Checking saved CI/CD webhook settings for ${displayScope}.`,
      hasUrl: false,
      hasSecret: false,
      lastVerifiedAt,
    };
  }

  if (input.loadError && !input.webhookInfo) {
    return {
      state: 'UNAVAILABLE',
      badgeLabel: 'Unavailable',
      tone: 'NEUTRAL',
      summary: input.loadError,
      hasUrl: false,
      hasSecret: false,
      lastVerifiedAt,
    };
  }

  const info = input.webhookInfo;
  const hasUrl = typeof info?.url === 'string' && info.url.trim().length > 0;
  const hasSecret = Boolean(info?.configured || info?.token);

  if (hasSecret && hasUrl) {
    const configuredAtMs = parseValidTimestamp(info?.configuredAt, nowMs);
    const latestInvalidation = pickLatestTimestampEntry(
      [
        info?.configuredAt,
        ...(input.auditEvents ?? [])
          .filter(
            (e) =>
              e.action_type === 'WEBHOOK_SECRET_ROTATED' ||
              e.action_type === 'WORKSPACE_RESET',
          )
          .map((e) => e.created_at),
      ],
      nowMs,
    );

    const invalidatedBySecretOrReset = Boolean(
      latestDelivery &&
        latestInvalidation &&
        latestDelivery.ms <= latestInvalidation.ms,
    );
    const isRecentDelivery = Boolean(
      latestDelivery && nowMs - latestDelivery.ms <= INTEGRATION_VERIFICATION_MAX_AGE_MS,
    );
    const verifiedCurrent = Boolean(
      latestDelivery &&
        isRecentDelivery &&
        configuredAtMs !== null &&
        !invalidatedBySecretOrReset,
    );

    if (verifiedCurrent) {
      return {
        state: 'VERIFIED',
        badgeLabel: 'Active',
        tone: 'CLEARED',
        summary: 'Webhook endpoint and current project token are saved, with recent CI/CD delivery verified.',
        hasUrl,
        hasSecret,
        lastVerifiedAt,
      };
    }

    let configuredSummary = `Webhook endpoint and token are saved for ${displayScope}. No automated CI/CD delivery has been recorded yet.`;
    if (configuredAtMs === null) {
      configuredSummary = latestDelivery
        ? 'Configured — awaiting a verifiable post-upgrade delivery. Past deliveries could not be verified against the current secret age; keep your existing secret or rotate once to track verified deliveries.'
        : `Configured — awaiting a verifiable post-upgrade delivery for ${displayScope}. Legacy secret has no recorded creation timestamp; rotate secret once to confirm fresh deliveries.`;
    } else if (latestDelivery) {
      if (invalidatedBySecretOrReset) {
        configuredSummary =
          'Webhook endpoint and token are configured, but the last recorded delivery predates the current secret or workspace reset.';
      } else if (!isRecentDelivery) {
        configuredSummary =
          'Webhook endpoint and token are configured, but the last recorded delivery is older than 14 days. Send a test scan to confirm current delivery.';
      }
    }

    return {
      state: 'CONFIGURED',
      badgeLabel: 'Configured',
      tone: 'INFO',
      summary: configuredSummary,
      hasUrl,
      hasSecret,
      lastVerifiedAt,
    };
  }

  if (hasUrl && !hasSecret) {
    return {
      state: 'SETUP_REQUIRED',
      badgeLabel: 'Setup ready',
      tone: 'AT_RISK',
      summary: 'Webtrigger endpoint is ready, but no webhook token has been generated yet.',
      hasUrl,
      hasSecret,
      lastVerifiedAt,
    };
  }

  if (!hasUrl && hasSecret) {
    return {
      state: 'PENDING_DEPLOY',
      badgeLabel: 'Pending deploy',
      tone: 'AT_RISK',
      summary: 'Webhook token is saved, but no live Forge webtrigger URL is provisioned in this environment.',
      hasUrl,
      hasSecret,
      lastVerifiedAt,
    };
  }

  return {
    state: 'NOT_CONFIGURED',
    badgeLabel: 'Not configured',
    tone: 'NEUTRAL',
    summary: 'No webhook token or deployed webtrigger URL is configured yet.',
    hasUrl,
    hasSecret,
    lastVerifiedAt,
  };
}
