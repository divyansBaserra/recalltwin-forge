import type {
  AdvisoryRecord,
  ApplicabilityStatus,
  PackageFindingRecord,
  VulnerabilityGatePolicy,
  VulnerabilitySeverity,
} from '../../../../src/domain/types';

export const FINDINGS_PAGE_SIZE = 20;

export const POLICY_SEVERITY_OPTIONS: ReadonlyArray<{
  value: VulnerabilitySeverity;
  label: string;
}> = [
  { value: 'CRITICAL', label: 'Critical' },
  { value: 'HIGH', label: 'High' },
  { value: 'MEDIUM', label: 'Medium' },
  { value: 'LOW', label: 'Low' },
  { value: 'INFO', label: 'Info' },
];

export type SeverityFilter = 'ALL' | VulnerabilitySeverity;
export type ApplicabilityFilter = 'ALL' | ApplicabilityStatus;
export type FindingSortField = 'NONE' | 'SEVERITY' | 'APPLICABILITY' | 'PACKAGE' | 'ADVISORY';
export type SortDirection = 'asc' | 'desc';

const SEVERITY_RANK: Record<VulnerabilitySeverity, number> = {
  CRITICAL: 0,
  HIGH: 1,
  MEDIUM: 2,
  LOW: 3,
  INFO: 4,
  NONE: 5,
  UNKNOWN: 6,
};

const APPLICABILITY_RANK: Record<ApplicabilityStatus, number> = {
  AFFECTED: 0,
  UNKNOWN: 1,
  FIXED: 2,
  NOT_AFFECTED: 3,
};

export interface ManualTriageInput {
  findingId: string;
  applicabilityStatus: ApplicabilityStatus;
  recommendedUpgrade: string | null;
  analysisDetail: string | null;
}

export interface PaginatedFindingsResult {
  totalCount: number;
  filteredCount: number;
  totalPages: number;
  currentPage: number;
  showingFrom: number;
  showingTo: number;
  visibleFindings: PackageFindingRecord[];
}

export function filterAndPaginateFindings(params: {
  findings: ReadonlyArray<PackageFindingRecord>;
  advisoriesById: ReadonlyMap<string, AdvisoryRecord>;
  lotNamesById: ReadonlyMap<string, string>;
  severityFilter: SeverityFilter;
  applicabilityFilter: ApplicabilityFilter;
  searchQuery?: string;
  sortBy?: FindingSortField;
  sortDir?: SortDirection;
  page: number;
  pageSize?: number;
}): PaginatedFindingsResult {
  const pageSize = Math.max(1, params.pageSize ?? FINDINGS_PAGE_SIZE);
  const q = (params.searchQuery ?? '').trim().toLowerCase();

  const filtered = params.findings.filter((finding) => {
    const adv = params.advisoriesById.get(finding.advisoryId);
    const sev: VulnerabilitySeverity = adv?.primarySeverity ?? 'UNKNOWN';
    if (params.severityFilter !== 'ALL' && sev !== params.severityFilter) {
      return false;
    }
    if (params.applicabilityFilter !== 'ALL' && finding.applicabilityStatus !== params.applicabilityFilter) {
      return false;
    }
    if (!q) {
      return true;
    }
    const pkgLabel = params.lotNamesById.get(finding.lotId) ?? finding.lotId;
    const haystack = [
      adv?.primaryId ?? finding.advisoryId,
      adv?.summary ?? '',
      adv?.sourceName ?? '',
      pkgLabel,
      finding.fixedVersion ?? '',
      finding.recommendedUpgrade ?? '',
      finding.analysisDetail ?? '',
    ]
      .join(' ')
      .toLowerCase();
    return haystack.includes(q);
  });

  const sortBy = params.sortBy ?? 'NONE';
  const dirMult = params.sortDir === 'desc' ? -1 : 1;
  const sorted =
    sortBy === 'NONE'
      ? filtered
      : [...filtered].sort((a, b) => {
          const advA = params.advisoriesById.get(a.advisoryId);
          const advB = params.advisoriesById.get(b.advisoryId);
          let cmp = 0;
          if (sortBy === 'SEVERITY') {
            const rankA = SEVERITY_RANK[advA?.primarySeverity ?? 'UNKNOWN'] ?? 9;
            const rankB = SEVERITY_RANK[advB?.primarySeverity ?? 'UNKNOWN'] ?? 9;
            cmp = rankA - rankB;
          } else if (sortBy === 'APPLICABILITY') {
            cmp =
              (APPLICABILITY_RANK[a.applicabilityStatus] ?? 9) -
              (APPLICABILITY_RANK[b.applicabilityStatus] ?? 9);
          } else if (sortBy === 'PACKAGE') {
            const pkgA = params.lotNamesById.get(a.lotId) ?? a.lotId;
            const pkgB = params.lotNamesById.get(b.lotId) ?? b.lotId;
            cmp = pkgA.localeCompare(pkgB);
          } else if (sortBy === 'ADVISORY') {
            const idA = advA?.primaryId ?? a.advisoryId;
            const idB = advB?.primaryId ?? b.advisoryId;
            cmp = idA.localeCompare(idB);
          }
          return cmp * dirMult;
        });

  const totalCount = params.findings.length;
  const filteredCount = sorted.length;
  const totalPages = Math.max(1, Math.ceil(filteredCount / pageSize));
  const currentPage = Math.max(1, Math.min(Math.floor(params.page) || 1, totalPages));
  const startIdx = (currentPage - 1) * pageSize;
  const visibleFindings = sorted.slice(startIdx, startIdx + pageSize);

  return {
    totalCount,
    filteredCount,
    totalPages,
    currentPage,
    showingFrom: filteredCount === 0 ? 0 : startIdx + 1,
    showingTo: startIdx + visibleFindings.length,
    visibleFindings,
  };
}

export function togglePolicySeverity(
  current: ReadonlyArray<VulnerabilitySeverity>,
  severity: VulnerabilitySeverity,
): VulnerabilitySeverity[] {
  const set = new Set<VulnerabilitySeverity>(current);
  if (set.has(severity)) {
    set.delete(severity);
  } else {
    set.add(severity);
  }
  return POLICY_SEVERITY_OPTIONS.map((o) => o.value).filter((sev) => set.has(sev));
}

export function normalizePolicySeverities(
  severities: ReadonlyArray<VulnerabilitySeverity>,
): VulnerabilitySeverity[] {
  const set = new Set<VulnerabilitySeverity>(severities);
  return POLICY_SEVERITY_OPTIONS.map((o) => o.value).filter((sev) => set.has(sev));
}

export function havePolicyDraftChanges(
  draft: VulnerabilityGatePolicy,
  baseline: VulnerabilityGatePolicy,
): boolean {
  if (draft.mode !== baseline.mode) return true;
  if (Boolean(draft.blockOnUnknownApplicability) !== Boolean(baseline.blockOnUnknownApplicability)) {
    return true;
  }
  const a = normalizePolicySeverities(draft.blockOnAffectedSeverities);
  const b = normalizePolicySeverities(baseline.blockOnAffectedSeverities);
  if (a.length !== b.length) return true;
  return a.some((sev, idx) => sev !== b[idx]);
}

export function validatePolicyDraft(
  draft: VulnerabilityGatePolicy,
): { valid: true } | { valid: false; error: string } {
  if (
    draft.mode === 'ENFORCE_POLICY' &&
    normalizePolicySeverities(draft.blockOnAffectedSeverities).length === 0 &&
    !draft.blockOnUnknownApplicability
  ) {
    return {
      valid: false,
      error: 'Select at least one severity or unconfirmed applicability before saving Block releases mode.',
    };
  }
  return { valid: true };
}

export interface PolicyViewState {
  status: 'READY' | 'CORRUPT' | 'UNAVAILABLE';
  savedPolicy: VulnerabilityGatePolicy | null;
  statusLabel: string;
  explanation: string;
}

export function resolvePolicyViewState(params: {
  vulnerabilityPolicy?: VulnerabilityGatePolicy | null;
  vulnerabilityPolicyCorrupt?: boolean;
  vulnerabilityPolicyError?: string;
}): PolicyViewState {
  if (params.vulnerabilityPolicyCorrupt) {
    return {
      status: 'CORRUPT',
      savedPolicy: null,
      statusLabel: 'Corrupted — fail closed',
      explanation: `Stored vulnerability release policy is corrupted or unsupported (${params.vulnerabilityPolicyError ?? 'invalid policy'}). Jira release gates fail closed until a valid policy is saved.`,
    };
  }
  if (!params.vulnerabilityPolicy) {
    return {
      status: 'UNAVAILABLE',
      savedPolicy: null,
      statusLabel: 'Policy unavailable',
      explanation:
        'Stored vulnerability policy could not be loaded from the backend. Refresh the dashboard or save an explicit policy before relying on gate enforcement.',
    };
  }
  const policy = params.vulnerabilityPolicy;
  if (policy.mode === 'ENFORCE_POLICY') {
    const sevs = policy.blockOnAffectedSeverities.length > 0
      ? policy.blockOnAffectedSeverities.join(', ')
      : 'no severities selected';
    const unknownText = policy.blockOnUnknownApplicability ? ' and unknown applicability' : '';
    return {
      status: 'READY',
      savedPolicy: policy,
      statusLabel: 'Block releases',
      explanation: `Block releases is active: Jira release transitions are blocked for affected severities (${sevs})${unknownText}. Warn only surfaces non-blocking warnings instead.`,
    };
  }
  return {
    status: 'READY',
    savedPolicy: policy,
    statusLabel: 'Warn only',
    explanation:
      'Warn only is active: security issues surface warnings in Jira and Rovo without blocking transitions. Switch to Block releases to block affected severities or unknown applicability.',
  };
}

export function buildManualTriagePayload(input: {
  findingId: string;
  applicabilityStatus: ApplicabilityStatus;
  recommendedUpgrade: string;
  analysisDetail: string;
}): ManualTriageInput {
  const cleanUpgrade = input.recommendedUpgrade.trim().slice(0, 512);
  const cleanDetail = input.analysisDetail.trim().slice(0, 1000);
  return {
    findingId: input.findingId,
    applicabilityStatus: input.applicabilityStatus,
    recommendedUpgrade: cleanUpgrade.length > 0 ? cleanUpgrade : null,
    analysisDetail: cleanDetail.length > 0 ? cleanDetail : null,
  };
}

export interface SeverityBreakdownBucket {
  severity: VulnerabilitySeverity;
  label: string;
  count: number;
  openCount: number;
  affectedCount: number;
  unknownCount: number;
  fixedCount: number;
  notAffectedCount: number;
  pct: number;
}

export interface SeverityBreakdownResult {
  total: number;
  openCount: number;
  affectedCount: number;
  unknownCount: number;
  buckets: SeverityBreakdownBucket[];
}

const ORDERED_BREAKDOWN_SEVERITIES: ReadonlyArray<{ severity: VulnerabilitySeverity; label: string }> = [
  { severity: 'CRITICAL', label: 'Critical' },
  { severity: 'HIGH', label: 'High' },
  { severity: 'MEDIUM', label: 'Medium' },
  { severity: 'LOW', label: 'Low' },
];

export function computeSeverityBreakdown(
  findings: ReadonlyArray<PackageFindingRecord>,
  advisoriesById: ReadonlyMap<string, AdvisoryRecord>,
  lotIdFilter?: string,
): SeverityBreakdownResult {
  const scoped = lotIdFilter ? findings.filter((f) => f.lotId === lotIdFilter) : findings;
  const map = new Map<VulnerabilitySeverity, SeverityBreakdownBucket>();
  const ensure = (severity: VulnerabilitySeverity, label: string): SeverityBreakdownBucket => {
    const existing = map.get(severity);
    if (existing) return existing;
    const created: SeverityBreakdownBucket = {
      severity,
      label,
      count: 0,
      openCount: 0,
      affectedCount: 0,
      unknownCount: 0,
      fixedCount: 0,
      notAffectedCount: 0,
      pct: 0,
    };
    map.set(severity, created);
    return created;
  };

  for (const item of ORDERED_BREAKDOWN_SEVERITIES) {
    ensure(item.severity, item.label);
  }

  let openCount = 0;
  let affectedCount = 0;
  let unknownCount = 0;

  for (const f of scoped) {
    const rawSev = advisoriesById.get(f.advisoryId)?.primarySeverity ?? 'UNKNOWN';
    const normalizedSev: VulnerabilitySeverity =
      rawSev === 'CRITICAL' || rawSev === 'HIGH' || rawSev === 'MEDIUM' || rawSev === 'LOW'
        ? rawSev
        : 'UNKNOWN';
    const bucket = ensure(
      normalizedSev,
      normalizedSev === 'UNKNOWN' ? 'Unrated' : normalizedSev.charAt(0) + normalizedSev.slice(1).toLowerCase(),
    );
    bucket.count += 1;
    if (f.applicabilityStatus === 'AFFECTED') {
      bucket.openCount += 1;
      bucket.affectedCount += 1;
      openCount += 1;
      affectedCount += 1;
    } else if (f.applicabilityStatus === 'UNKNOWN') {
      bucket.openCount += 1;
      bucket.unknownCount += 1;
      openCount += 1;
      unknownCount += 1;
    } else if (f.applicabilityStatus === 'FIXED') {
      bucket.fixedCount += 1;
    } else if (f.applicabilityStatus === 'NOT_AFFECTED') {
      bucket.notAffectedCount += 1;
    }
  }

  const total = scoped.length;
  const baseOrder: SeverityBreakdownBucket[] = ORDERED_BREAKDOWN_SEVERITIES.map((item) => {
    const b = map.get(item.severity)!;
    return { ...b, pct: total > 0 ? Math.round((b.count / total) * 100) : 0 };
  });
  const unknownBucket = map.get('UNKNOWN');
  if (unknownBucket && unknownBucket.count > 0) {
    baseOrder.push({ ...unknownBucket, pct: total > 0 ? Math.round((unknownBucket.count / total) * 100) : 0 });
  }

  return {
    total,
    openCount,
    affectedCount,
    unknownCount,
    buckets: baseOrder,
  };
}
