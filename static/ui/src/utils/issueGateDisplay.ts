import type { IssueReleaseGateEvaluation } from '../../../../src/domain/types';

export const MAX_BULK_HOLD_SELECTION = 10;

export interface IssueGatePresentation {
  badgeClass: 'rt-badge-CLEARED' | 'rt-badge-QUARANTINED' | 'rt-badge-AT_RISK';
  badgeLabel: string;
  isErrorReason: boolean;
  reason: string | null;
  warnings: string[];
  vulnerabilityCounts: IssueReleaseGateEvaluation['vulnerabilityCounts'] | null;
  findingsTruncated: boolean;
  policyMode: IssueReleaseGateEvaluation['policyMode'] | null;
  policyCorrupt: boolean;
}

/**
 * Maps authoritative backend release-gate evaluation to issue-panel presentation.
 * Never infers Cleared locally when authoritative evaluation is missing or failed.
 */
export function resolveIssueGatePresentation(
  evaluation?: IssueReleaseGateEvaluation | null,
): IssueGatePresentation {
  if (!evaluation || evaluation.status === 'UNAVAILABLE') {
    return {
      badgeClass: 'rt-badge-AT_RISK',
      badgeLabel: 'Status unavailable',
      isErrorReason: false,
      reason: evaluation?.reason ?? 'Authoritative release-gate evaluation is unavailable.',
      warnings: evaluation?.warnings ?? [],
      vulnerabilityCounts: evaluation ? evaluation.vulnerabilityCounts : null,
      findingsTruncated: Boolean(evaluation?.findingsTruncated),
      policyMode: evaluation?.policyMode ?? null,
      policyCorrupt: Boolean(evaluation?.policyCorrupt),
    };
  }

  if (evaluation.status === 'BLOCKED') {
    return {
      badgeClass: 'rt-badge-QUARANTINED',
      badgeLabel: 'Blocked',
      isErrorReason: true,
      reason: evaluation.reason ?? 'Release gate blocked.',
      warnings: evaluation.warnings,
      vulnerabilityCounts: evaluation.vulnerabilityCounts,
      findingsTruncated: evaluation.findingsTruncated,
      policyMode: evaluation.policyMode,
      policyCorrupt: evaluation.policyCorrupt,
    };
  }

  if (evaluation.status === 'INDETERMINATE') {
    return {
      badgeClass: 'rt-badge-QUARANTINED',
      badgeLabel: 'Indeterminate · Blocked',
      isErrorReason: true,
      reason: evaluation.reason ?? 'Release gate safety is indeterminate and fails closed.',
      warnings: evaluation.warnings,
      vulnerabilityCounts: evaluation.vulnerabilityCounts,
      findingsTruncated: evaluation.findingsTruncated,
      policyMode: evaluation.policyMode,
      policyCorrupt: evaluation.policyCorrupt,
    };
  }

  return {
    badgeClass: 'rt-badge-CLEARED',
    badgeLabel: 'Cleared',
    isErrorReason: false,
    reason: null,
    warnings: evaluation.warnings,
    vulnerabilityCounts: evaluation.vulnerabilityCounts,
    findingsTruncated: evaluation.findingsTruncated,
    policyMode: evaluation.policyMode,
    policyCorrupt: evaluation.policyCorrupt,
  };
}

export function toggleBoundedBulkSelection(
  current: ReadonlyArray<string>,
  lotId: string,
  maxSelection: number = MAX_BULK_HOLD_SELECTION,
): string[] {
  if (current.includes(lotId)) {
    return current.filter((id) => id !== lotId);
  }
  if (current.length >= maxSelection) {
    return [...current];
  }
  return [...current, lotId];
}

export function selectVisibleBulkBatch(
  visibleIds: ReadonlyArray<string>,
  maxSelection: number = MAX_BULK_HOLD_SELECTION,
): { selectedIds: string[]; capped: boolean } {
  if (visibleIds.length <= maxSelection) {
    return { selectedIds: [...visibleIds], capped: false };
  }
  return { selectedIds: visibleIds.slice(0, maxSelection), capped: true };
}

export function summarizeBulkHoldOutcome(
  requestedCount: number,
  result: { quarantinedCount: number; lotCodes: string[] },
): { allSucceeded: boolean; succeededCount: number; failedCount: number; message: string } {
  const succeededCount = Math.max(0, Math.min(requestedCount, result.quarantinedCount));
  const failedCount = Math.max(0, requestedCount - succeededCount);
  const codesText = result.lotCodes.length > 0 ? `: ${result.lotCodes.join(', ')}` : '';
  if (failedCount === 0) {
    return {
      allSucceeded: true,
      succeededCount,
      failedCount: 0,
      message: `Placed ${succeededCount} of ${requestedCount} release(s) on hold (${succeededCount} succeeded, 0 failed)${codesText}.`,
    };
  }
  return {
    allSucceeded: false,
    succeededCount,
    failedCount,
    message: `Bulk hold incomplete: ${succeededCount} succeeded, ${failedCount} skipped/failed out of ${requestedCount} selected${codesText}.`,
  };
}

export function parsePartialBulkHoldError(
  requestedCount: number,
  err: unknown,
): { succeededCount: number; failedCount: number; succeededCodes: string[]; message: string } {
  const raw = err instanceof Error ? err.message : 'Batch release hold failed.';
  const match = raw.match(/already quarantined:\s*([^)]+)\)/i);
  const rawCodes = match?.[1]?.trim();
  const succeededCodes =
    rawCodes && rawCodes.toLowerCase() !== 'none'
      ? rawCodes
          .split(',')
          .map((c) => c.trim())
          .filter(Boolean)
      : [];
  const succeededCount = Math.min(requestedCount, succeededCodes.length);
  const failedCount = Math.max(0, requestedCount - succeededCount);
  const prefix =
    succeededCount > 0
      ? `Partial bulk hold failure: ${succeededCount} succeeded (${succeededCodes.join(', ')}), ${failedCount} failed.`
      : `Bulk hold failed: 0 succeeded, ${requestedCount} failed.`;
  return {
    succeededCount,
    failedCount,
    succeededCodes,
    message: `${prefix} ${raw}`,
  };
}
