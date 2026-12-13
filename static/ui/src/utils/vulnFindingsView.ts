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

  const totalCount = params.findings.length;
  const filteredCount = filtered.length;
  const totalPages = Math.max(1, Math.ceil(filteredCount / pageSize));
  const currentPage = Math.max(1, Math.min(Math.floor(params.page) || 1, totalPages));
  const startIdx = (currentPage - 1) * pageSize;
  const visibleFindings = filtered.slice(startIdx, startIdx + pageSize);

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
      statusLabel: 'Enforce Gate',
      explanation: `Enforce Gate is active: Jira release transitions are blocked for affected severities (${sevs})${unknownText}. Advisory Warning surfaces non-blocking CVE warnings instead.`,
    };
  }
  return {
    status: 'READY',
    savedPolicy: policy,
    statusLabel: 'Advisory Warning (Default)',
    explanation:
      'Advisory Warning is active: CVEs surface warnings in Jira and Rovo without blocking release transitions. Switch to Enforce Gate to block affected severities or unknown applicability.',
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
