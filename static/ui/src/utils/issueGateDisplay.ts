import type {
  BlastRadiusInput,
  ComponentLot,
  IssueReleaseGateEvaluation,
} from '../../../../src/domain/types';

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
    badgeLabel: 'Ready',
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

/**
 * Resolves all unique package releases linked to a specific Jira issue within the active project.
 */
export function resolveLinkedLotsForIssue(params: {
  issueKey?: string | null;
  linkedLotId?: string | null;
  dataset: Pick<BlastRadiusInput, 'lots' | 'artifacts' | 'edges'>;
}): ComponentLot[] {
  const lotsById = new Map(params.dataset.lots.map((l) => [l.id, l]));
  const result: ComponentLot[] = [];
  const seen = new Set<string>();

  const normalizedKey = (params.issueKey ?? '').trim().toUpperCase();
  if (normalizedKey) {
    const issueArtifactIds = new Set(
      params.dataset.artifacts
        .filter((a) => a.kind === 'JIRA_ISSUE' && a.externalKey.trim().toUpperCase() === normalizedKey)
        .map((a) => a.id),
    );
    for (const edge of params.dataset.edges) {
      if (edge.relation !== 'TRACKED_IN_JIRA' || !issueArtifactIds.has(edge.targetId)) continue;
      const lot = lotsById.get(edge.sourceId);
      if (lot && !seen.has(lot.id)) {
        seen.add(lot.id);
        result.push(lot);
      }
    }
  }

  if (params.linkedLotId && !seen.has(params.linkedLotId)) {
    const fallback = lotsById.get(params.linkedLotId);
    if (fallback) {
      seen.add(fallback.id);
      result.push(fallback);
    }
  }

  return result;
}

export interface IssuePanelErrorClassification {
  kind: 'PERMISSION_DENIED' | 'ERROR';
  title: string;
  summary: string;
  guidance: string;
}

export function classifyIssuePanelError(errorMsg?: string | null): IssuePanelErrorClassification {
  const clean = (errorMsg ?? '').trim() || 'Unable to load Jira issue release gate details.';
  const isPerm =
    /permission|not authorized|unauthorized|forbidden|\b403\b|BROWSE_PROJECTS|EDIT_ISSUES/i.test(clean);
  if (isPerm) {
    return {
      kind: 'PERMISSION_DENIED',
      title: 'Missing Jira permissions',
      summary: clean,
      guidance:
        'Ask a Jira project admin for project browse or issue edit access to view or update RecallTwin release checks.',
    };
  }
  return {
    kind: 'ERROR',
    title: 'Unable to load release gate details',
    summary: clean,
    guidance: 'Try reloading the panel. Opening this panel is read-only and never changes release status.',
  };
}

export interface IssueGateNarrative {
  headline: string;
  whyText: string;
  nextStepText: string;
}

export function buildIssueGateNarrative(params: {
  issueKey?: string;
  gateView: IssueGatePresentation;
  inspectedLot?: ComponentLot;
  linkedCount: number;
  linkedReleaseLabel: string;
}): IssueGateNarrative {
  const { issueKey, gateView, inspectedLot, linkedCount, linkedReleaseLabel } = params;
  const issueRef = issueKey ?? 'this issue';
  const openVulnCount =
    (gateView.vulnerabilityCounts?.affected ?? 0) + (gateView.vulnerabilityCounts?.unknown ?? 0);

  if (gateView.badgeLabel === 'Status unavailable') {
    return {
      headline: `Release gate status could not be confirmed for ${issueRef}`,
      whyText: gateView.reason ?? 'Authoritative release-gate evaluation is unavailable.',
      nextStepText: 'Reload this panel or open RecallTwin Command Center before approving release transitions.',
    };
  }

  if (gateView.badgeLabel === 'Blocked' || gateView.badgeLabel === 'Indeterminate · Blocked') {
    const isPolicyCorrupt = gateView.policyCorrupt;
    const isHoldBlocked = inspectedLot?.status === 'QUARANTINED' || /hold/i.test(gateView.reason ?? '');
    return {
      headline: `Release gate blocked for ${issueRef}`,
      whyText: gateView.reason ?? `${linkedReleaseLabel} did not clear release checks.`,
      nextStepText: isPolicyCorrupt
        ? 'Open Security & policy in RecallTwin and save a valid release gate policy.'
        : isHoldBlocked
          ? 'Review why the linked release is on hold before removing the hold or shipping.'
          : openVulnCount > 0
            ? 'Review blocking security findings or update the release version before shipping.'
            : 'Open release details in RecallTwin to resolve the blocking condition.',
    };
  }

  return {
    headline:
      linkedCount > 1
        ? `All ${linkedCount} linked releases pass checks for ${issueRef}`
        : `Release checks pass for ${linkedReleaseLabel}`,
    whyText:
      gateView.warnings.length > 0
        ? `No blocking holds are active. Advisory note: ${gateView.warnings.join(' · ')}`
        : 'No manual holds or blocking policy violations apply to the linked package.',
    nextStepText:
      openVulnCount > 0
        ? 'Review non-blocking security items in RecallTwin or place this release on hold if remediation is needed.'
        : 'No action required here. Viewing this panel does not approve or change Jira issue status.',
  };
}
