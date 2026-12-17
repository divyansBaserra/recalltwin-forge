import type {
  AdvisoryRecord,
  AuditEventRow,
  ComponentLot,
  LinkedArtifact,
  LotEdge,
  PackageFindingRecord,
  PackageIdentityRecord,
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
    title: 'Import CycloneDX SBOM',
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
