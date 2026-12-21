import type {
  AdvisoryRecord,
  BlastRadiusResult,
  ComponentLot,
  PackageFindingRecord,
  PackageIdentityRecord,
  SimulationDelta,
  VulnerabilityGatePolicy,
  VulnerabilitySeverity,
} from '../types';
import { formatPackageDisplayName, formatVulnerabilitySeverity } from './editorialFormat';

export type SimulatedGateVerdict = 'PASS' | 'WARN' | 'BLOCKED' | 'INDETERMINATE';

export interface SimulatedGateCondition {
  id: 'HOLD' | 'POLICY' | 'FINDINGS' | 'GRAPH';
  label: string;
  outcome: 'BLOCKING' | 'WARNING' | 'PASSED' | 'INFO';
  badgeLabel: string;
  detail: string;
}

export interface SimulatedGateReasonItem {
  id: string;
  severityGroup: 'BLOCKING' | 'WARNING' | 'INFO';
  title: string;
  detail: string;
  actionLabel?: string;
  actionTarget?: 'FINDING' | 'POLICY' | 'RELEASE';
  finding?: PackageFindingRecord;
  lotCode?: string;
}

export interface SimulatedGateResult {
  isSimulationOnly: true;
  releaseLabel: string;
  releaseStatusLabel: 'On hold' | 'Needs review' | 'Ready';
  linkedIssueKeys: string[];
  affectedServiceCount: number;
  checkedPackageCount: number;
  verdict: SimulatedGateVerdict;
  headline: string;
  summary: string;
  conditions: SimulatedGateCondition[];
  blockingItems: SimulatedGateReasonItem[];
  warningItems: SimulatedGateReasonItem[];
  informationalItems: SimulatedGateReasonItem[];
  recommendedNextStep: string;
}

function summarizeSeverities(severities: ReadonlyArray<VulnerabilitySeverity>): string {
  if (severities.length === 0) return 'none';
  return severities.map((s) => formatVulnerabilitySeverity(s)).join(', ');
}

/**
 * Evaluates a simulated release gate verdict strictly from existing release, blast, finding,
 * and policy rules without modifying live release or Jira state.
 */
export function simulateReleaseGateEvaluation(input: {
  targetLot?: ComponentLot | null;
  blast: BlastRadiusResult | null;
  packageIdentities?: PackageIdentityRecord[];
  advisories?: AdvisoryRecord[];
  packageFindings?: PackageFindingRecord[];
  findingsTruncated?: boolean;
  vulnerabilityPolicy?: VulnerabilityGatePolicy;
  vulnerabilityPolicyCorrupt?: boolean;
  vulnerabilityPolicyError?: string;
  linkedIssueKeys?: string[];
}): SimulatedGateResult | null {
  const lot = input.targetLot;
  if (!lot) return null;

  const identityByLotId = new Map((input.packageIdentities ?? []).map((p) => [p.lotId, p]));
  const advisoryById = new Map((input.advisories ?? []).map((a) => [a.id, a]));
  const releaseLabel = formatPackageDisplayName(lot, identityByLotId.get(lot.id));
  const releaseStatusLabel =
    lot.status === 'QUARANTINED' ? 'On hold' : lot.status === 'AT_RISK' ? 'Needs review' : 'Ready';

  const checkedLots =
    input.blast && input.blast.affectedLots.length > 0 ? input.blast.affectedLots : [lot];
  const checkedLotIds = new Set(checkedLots.map((l) => l.id));
  const affectedServiceCount = input.blast?.affectedAssemblies?.length ?? 0;

  const blockingItems: SimulatedGateReasonItem[] = [];
  const warningItems: SimulatedGateReasonItem[] = [];
  const informationalItems: SimulatedGateReasonItem[] = [];

  // 1. Release hold status check (matches backend evaluateGateTargetAndBlast)
  const heldLots = checkedLots.filter((l) => l.status === 'QUARANTINED');
  const reviewLots = checkedLots.filter((l) => l.status === 'AT_RISK');
  for (const held of heldLots) {
    const label = formatPackageDisplayName(held, identityByLotId.get(held.id));
    blockingItems.push({
      id: `hold-${held.id}`,
      severityGroup: 'BLOCKING',
      title: `${label} is on manual release hold`,
      detail: 'Any linked package on hold blocks Jira release gate checks until the hold is removed.',
      actionLabel: 'Inspect release details',
      actionTarget: 'RELEASE',
      lotCode: held.lotCode,
    });
  }
  for (const rev of reviewLots) {
    const label = formatPackageDisplayName(rev, identityByLotId.get(rev.id));
    warningItems.push({
      id: `review-${rev.id}`,
      severityGroup: 'WARNING',
      title: `${label} is marked Needs review`,
      detail: 'Needs review serves as an advisory caution and does not block on hold status alone.',
      actionLabel: 'Inspect release details',
      actionTarget: 'RELEASE',
      lotCode: rev.lotCode,
    });
  }

  // 2. Policy configuration state check
  const policyCorrupt = Boolean(input.vulnerabilityPolicyCorrupt);
  const policy = input.vulnerabilityPolicy;
  if (policyCorrupt) {
    blockingItems.push({
      id: 'policy-corrupt',
      severityGroup: 'BLOCKING',
      title: 'Release gate policy could not be verified (fails closed)',
      detail:
        input.vulnerabilityPolicyError ??
        'Stored vulnerability policy is corrupted or unsupported; gates block until a valid policy is saved.',
      actionLabel: 'Open policy settings',
      actionTarget: 'POLICY',
    });
  } else if (!policy) {
    warningItems.push({
      id: 'policy-unavailable',
      severityGroup: 'WARNING',
      title: 'Release gate policy is unavailable in preview',
      detail: 'Check Security & policy settings before relying on automated gate pass verdicts.',
      actionLabel: 'Open policy settings',
      actionTarget: 'POLICY',
    });
  }

  // 3. Vulnerability findings check across checked packages (matches evaluateLotsVulnerabilityPolicy)
  const scopedFindings = (input.packageFindings ?? []).filter((f) => checkedLotIds.has(f.lotId));
  const blockSet = new Set(policy?.blockOnAffectedSeverities ?? []);
  let resolvedCount = 0;

  for (const finding of scopedFindings) {
    if (finding.applicabilityStatus === 'FIXED' || finding.applicabilityStatus === 'NOT_AFFECTED') {
      resolvedCount += 1;
      continue;
    }

    const adv = advisoryById.get(finding.advisoryId);
    const sev: VulnerabilitySeverity = adv?.primarySeverity ?? 'UNKNOWN';
    const sevLabel = formatVulnerabilitySeverity(sev);
    const advKey = adv?.primaryId ?? 'Security finding';
    const affectedLot = checkedLots.find((l) => l.id === finding.lotId) ?? lot;
    const pkgName = formatPackageDisplayName(affectedLot, identityByLotId.get(affectedLot.id));

    if (finding.applicabilityStatus === 'AFFECTED') {
      if (!policyCorrupt && policy?.mode === 'ENFORCE_POLICY' && blockSet.has(sev)) {
        blockingItems.push({
          id: `finding-${finding.id}`,
          severityGroup: 'BLOCKING',
          title: `${advKey} (${sevLabel}) affects ${pkgName}`,
          detail: `Matches active Block releases rule for ${sevLabel} issues.`,
          actionLabel: `Review ${advKey}`,
          actionTarget: 'FINDING',
          finding,
          lotCode: affectedLot.lotCode,
        });
      } else {
        warningItems.push({
          id: `finding-${finding.id}`,
          severityGroup: 'WARNING',
          title: `${advKey} (${sevLabel}) affects ${pkgName}`,
          detail:
            policy?.mode === 'ENFORCE_POLICY'
              ? `${sevLabel} is not selected in Block releases severity rules, so it warns without blocking.`
              : 'Release gate mode is set to Warn only, so this issue alerts reviewers without blocking.',
          actionLabel: `Review ${advKey}`,
          actionTarget: 'FINDING',
          finding,
          lotCode: affectedLot.lotCode,
        });
      }
      continue;
    }

    if (finding.applicabilityStatus === 'UNKNOWN') {
      if (!policyCorrupt && policy?.mode === 'ENFORCE_POLICY' && policy.blockOnUnknownApplicability) {
        blockingItems.push({
          id: `finding-${finding.id}`,
          severityGroup: 'BLOCKING',
          title: `${advKey} (${sevLabel}) needs applicability review on ${pkgName}`,
          detail: 'Active policy blocks releases while applicability remains unconfirmed.',
          actionLabel: `Review ${advKey}`,
          actionTarget: 'FINDING',
          finding,
          lotCode: affectedLot.lotCode,
        });
      } else {
        warningItems.push({
          id: `finding-${finding.id}`,
          severityGroup: 'WARNING',
          title: `${advKey} (${sevLabel}) needs applicability review on ${pkgName}`,
          detail: 'Unconfirmed applicability raises an advisory warning under current policy rules.',
          actionLabel: `Review ${advKey}`,
          actionTarget: 'FINDING',
          finding,
          lotCode: affectedLot.lotCode,
        });
      }
    }
  }

  // 4. Findings truncation & dependency graph bounds fail-closed checks
  const findingsTruncated = Boolean(input.findingsTruncated);
  if (findingsTruncated) {
    if (!policyCorrupt && policy?.mode === 'ENFORCE_POLICY') {
      blockingItems.push({
        id: 'findings-truncated',
        severityGroup: 'BLOCKING',
        title: 'Security findings list reached the evaluation limit',
        detail:
          'Because full project findings could not be evaluated here, Block releases mode fails closed at a Jira release gate.',
        actionLabel: 'Open policy settings',
        actionTarget: 'POLICY',
      });
    } else {
      warningItems.push({
        id: 'findings-truncated',
        severityGroup: 'WARNING',
        title: 'Security findings list reached the preview limit',
        detail:
          'Only the first 200 findings are loaded in this preview; confirm remaining findings in Security & policy before shipping.',
        actionLabel: 'Open policy settings',
        actionTarget: 'POLICY',
      });
    }
  }

  const graphUnavailable = input.blast === null;
  const truncated = Boolean(input.blast?.truncated);
  if (graphUnavailable) {
    warningItems.push({
      id: 'graph-unavailable',
      severityGroup: 'WARNING',
      title: 'Dependency impact graph is unavailable in preview',
      detail: 'Upstream/downstream linked packages could not be traversed here; verify linked releases before shipping.',
      actionLabel: 'Inspect release details',
      actionTarget: 'RELEASE',
    });
  } else if (truncated) {
    blockingItems.push({
      id: 'graph-truncated',
      severityGroup: 'BLOCKING',
      title: 'Dependency check hit the traversal safety limit',
      detail:
        input.blast?.truncationReason ??
        'Because the full dependency tree could not be verified, Jira release gates fail closed.',
      actionLabel: 'Inspect release details',
      actionTarget: 'RELEASE',
    });
  }

  if (resolvedCount > 0) {
    informationalItems.push({
      id: 'resolved-findings',
      severityGroup: 'INFO',
      title: `${resolvedCount} resolved or not-affected ${resolvedCount === 1 ? 'finding' : 'findings'} cleared`,
      detail: 'Findings marked Fixed or Confirmed not affected never block release transitions.',
    });
  }
  informationalItems.push({
    id: 'sim-no-mutation',
    severityGroup: 'INFO',
    title: 'Read-only check only',
    detail: 'No Jira status transition, release hold change, or audit record is written by this simulator.',
  });

  // Condition breakdown
  const hasBlockingFinding = blockingItems.some((b) => b.id.startsWith('finding-'));
  const hasBlockingTruncation = blockingItems.some((b) => b.id === 'findings-truncated');
  const hasWarningFinding = warningItems.some((w) => w.id.startsWith('finding-') || w.id === 'findings-truncated');

  const conditions: SimulatedGateCondition[] = [
    {
      id: 'HOLD',
      label: 'Release hold check',
      outcome: heldLots.length > 0 ? 'BLOCKING' : reviewLots.length > 0 ? 'WARNING' : 'PASSED',
      badgeLabel: heldLots.length > 0 ? 'Blocked' : reviewLots.length > 0 ? 'Needs review' : 'Passed',
      detail:
        heldLots.length > 0
          ? `${heldLots.length} checked ${heldLots.length === 1 ? 'package is' : 'packages are'} on manual hold.`
          : reviewLots.length > 0
            ? `${reviewLots.length} checked ${reviewLots.length === 1 ? 'package needs' : 'packages need'} review (advisory).`
            : `No active release holds across ${checkedLots.length} checked ${checkedLots.length === 1 ? 'package' : 'packages'}.`,
    },
    {
      id: 'POLICY',
      label: 'Release gate policy',
      outcome: policyCorrupt ? 'BLOCKING' : !policy ? 'WARNING' : 'INFO',
      badgeLabel: policyCorrupt
        ? 'Fail closed'
        : !policy
          ? 'Unavailable'
          : policy.mode === 'ENFORCE_POLICY'
            ? 'Block releases'
            : 'Warn only',
      detail: policyCorrupt
        ? 'Stored policy is invalid; release gates fail closed until repaired.'
        : !policy
          ? 'Stored policy settings could not be loaded.'
          : policy.mode === 'ENFORCE_POLICY'
            ? `Blocks affected severities (${summarizeSeverities(policy.blockOnAffectedSeverities)})${policy.blockOnUnknownApplicability ? ' and unconfirmed applicability' : ''}.`
            : 'Displays advisory warnings without blocking Jira transitions.',
    },
    {
      id: 'FINDINGS',
      label: 'Security findings',
      outcome: hasBlockingFinding || hasBlockingTruncation ? 'BLOCKING' : hasWarningFinding ? 'WARNING' : 'PASSED',
      badgeLabel: hasBlockingFinding
        ? 'Blocked'
        : hasBlockingTruncation
          ? 'Fail closed'
          : hasWarningFinding
            ? 'Warnings'
            : 'Passed',
      detail:
        scopedFindings.length === 0 && !findingsTruncated
          ? 'No security findings recorded for checked packages.'
          : `${blockingItems.filter((b) => b.id.startsWith('finding-')).length} blocking, ${warningItems.filter((w) => w.id.startsWith('finding-')).length} warning, ${resolvedCount} cleared${findingsTruncated ? ' (findings list truncated at preview limit)' : ''}.`,
    },
    {
      id: 'GRAPH',
      label: 'Dependency check scope',
      outcome: graphUnavailable ? 'WARNING' : truncated ? 'BLOCKING' : 'PASSED',
      badgeLabel: graphUnavailable ? 'Unavailable' : truncated ? 'Incomplete' : 'Complete',
      detail: graphUnavailable
        ? 'Dependency graph data could not be loaded for full multi-package evaluation.'
        : truncated
          ? input.blast?.truncationReason ?? 'Dependency graph traversal reached its safety bound.'
          : `Evaluated ${checkedLots.length} linked ${checkedLots.length === 1 ? 'package' : 'packages'} across ${affectedServiceCount} ${affectedServiceCount === 1 ? 'service' : 'services'}.`,
    },
  ];

  const onlyTruncationOrGraphBlock =
    blockingItems.length > 0 &&
    blockingItems.every((b) => b.id === 'findings-truncated' || b.id === 'graph-truncated');

  const verdict: SimulatedGateVerdict =
    blockingItems.length > 0
      ? onlyTruncationOrGraphBlock
        ? 'INDETERMINATE'
        : 'BLOCKED'
      : warningItems.length > 0
        ? 'WARN'
        : 'PASS';

  const headline =
    verdict === 'INDETERMINATE'
      ? 'Release gate clearance is indeterminate (fails closed)'
      : verdict === 'BLOCKED'
        ? 'This release would be blocked at a Jira release gate'
        : verdict === 'WARN'
          ? 'This release would pass with advisory warnings'
          : 'This release would pass the Jira release gate';

  const summary =
    verdict === 'INDETERMINATE'
      ? `${blockingItems[0].title}. Jira release gates fail closed until full dependency and finding checks complete.`
      : verdict === 'BLOCKED'
        ? `${blockingItems.length} blocking ${blockingItems.length === 1 ? 'condition prevents' : 'conditions prevent'} release clearance: ${blockingItems[0].title}.`
        : verdict === 'WARN'
          ? `${warningItems.length} advisory ${warningItems.length === 1 ? 'warning applies' : 'warnings apply'} (${warningItems[0].title}), but no blocking rules are triggered.`
          : `All ${checkedLots.length} checked ${checkedLots.length === 1 ? 'package clears' : 'packages clear'} current hold and security policy rules.`;

  const recommendedNextStep =
    verdict === 'INDETERMINATE' || verdict === 'BLOCKED'
      ? blockingItems[0].actionTarget === 'FINDING'
        ? 'Review the blocking security finding and upgrade or confirm whether this release is affected.'
        : blockingItems[0].actionTarget === 'POLICY'
          ? 'Open Security & policy and save a valid release gate policy or review truncated findings.'
          : 'Inspect the release hold in Releases and remove the hold only once verification is complete.'
      : verdict === 'WARN'
        ? 'Review the advisory warnings or switch Release gate policy to Block releases if these severities should block shipping.'
        : 'No blockers found. You can compare response plans below or return to Releases.';

  return {
    isSimulationOnly: true,
    releaseLabel,
    releaseStatusLabel,
    linkedIssueKeys: input.linkedIssueKeys ?? [],
    affectedServiceCount,
    checkedPackageCount: checkedLots.length,
    verdict,
    headline,
    summary,
    conditions,
    blockingItems,
    warningItems,
    informationalItems,
    recommendedNextStep,
  };
}

/**
 * Translates response simulation metrics into plain language for Jira release managers.
 */
export function describeScenarioPlainOutcome(
  row: SimulationDelta,
  delayDays: number,
): string {
  if (row.scenario === 'REROUTE_BACKUP') {
    if (row.backupSupplierName) {
      return `Move affected services to verified backup source ${row.backupSupplierName} (${row.capacityCoveragePct}% capacity covered) instead of waiting on a patch.`;
    }
    return 'Hold deployments and reallocate existing verified stock (no backup source is configured for this package yet).';
  }
  if (row.scenario === 'QUARANTINE_NOW') {
    return 'Place deployments on hold immediately while engineers review advisories and prepare a clean release.';
  }
  return `Wait ${delayDays} ${delayDays === 1 ? 'day' : 'days'} without holding deployments; modeled service and customer risk increases if an incident occurs.`;
}
