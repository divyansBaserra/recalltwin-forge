import { computeBlastRadius, matchLotMentionInText } from '../domain/blastRadius';
import { BlastRadiusInput, BlastRadiusResult, IssueReleaseGateEvaluation } from '../domain/types';
import { assertJiraIssueKey, assertSafeId, normalizeProjectKey } from '../domain/validation';
import {
  CorruptVulnerabilityPolicyError,
  evaluateLotsVulnerabilityPolicy,
  getVulnerabilityGatePolicy,
  readVulnerabilityGatePolicySafe,
  SafeVulnerabilityPolicyRead,
} from '../services/vulnPolicyService';
import {
  buildScopedJiraArtifactId,
  findLinkedArtifactScopeByIssueKey,
  findProjectJiraArtifactIdByIssueKey,
  isMissingTableError,
  listProjectLotMatchCandidates,
  loadGraphDataset,
  recordAuditEvent,
  resolveNodeIdByQuery,
  upsertArtifact,
  upsertEdge,
} from '../storage/repository';

function projectFromIssueKey(issueKey?: string): string {
  if (!issueKey) return 'GLOBAL';
  const prefix = issueKey.split('-')[0]?.trim().toUpperCase() ?? '';
  if (prefix === 'GLOBAL' || !/^[A-Z][A-Z0-9_]{0,19}$/.test(prefix)) {
    return 'GLOBAL';
  }
  return prefix;
}

type ParsedProjectScope =
  | { kind: 'ABSENT' }
  | { kind: 'VALID'; projectKey: string }
  | { kind: 'INVALID' };

function parseAuthoritativeProjectScope(raw: unknown): ParsedProjectScope {
  if (raw === undefined || raw === null) {
    return { kind: 'ABSENT' };
  }
  if (typeof raw !== 'string') {
    return { kind: 'INVALID' };
  }
  const trimmed = raw.trim().toUpperCase();
  if (trimmed.length === 0) {
    return { kind: 'ABSENT' };
  }
  if (trimmed === 'GLOBAL' || !/^[A-Z][A-Z0-9_]{0,19}$/.test(trimmed)) {
    return { kind: 'INVALID' };
  }
  return { kind: 'VALID', projectKey: normalizeProjectKey(trimmed) };
}

function resolveAuthoritativeEventProject(event?: {
  issue?: { key?: string; fields?: { project?: { key?: unknown } } };
}): { explicitProjectKey?: string; targetProjectKey?: string; invalidExplicitProject: boolean } {
  const parsed = parseAuthoritativeProjectScope(event?.issue?.fields?.project?.key);
  if (parsed.kind === 'INVALID') {
    return { explicitProjectKey: undefined, targetProjectKey: undefined, invalidExplicitProject: true };
  }
  const explicit = parsed.kind === 'VALID' ? parsed.projectKey : undefined;
  const prefix = event?.issue?.key ? projectFromIssueKey(event.issue.key) : 'GLOBAL';
  const effective = explicit ?? (prefix !== 'GLOBAL' ? prefix : undefined);
  return {
    explicitProjectKey: explicit,
    targetProjectKey: effective,
    invalidExplicitProject: false,
  };
}

export interface WorkflowValidatorEvent {
  issue?: {
    key?: string;
    fields?: {
      summary?: string;
      project?: {
        key?: unknown;
      };
    };
  };
}

export interface WorkflowValidatorResult {
  result: boolean;
  errorMessage?: string;
}

export interface JiraChangelogItem {
  field?: string;
  fieldId?: string;
  fromString?: string | null;
  toString?: string | null;
}

export interface IssueCreatedTriggerEvent {
  eventType?: string;
  issue?: {
    key?: string;
    fields?: {
      summary?: string;
      project?: {
        key?: unknown;
      };
    };
  };
  changelog?: {
    id?: string;
    items?: JiraChangelogItem[];
  };
  atlassianId?: string;
}

function shouldEvaluateIssueTrigger(event: IssueCreatedTriggerEvent): boolean {
  if (event?.eventType === 'avi:jira:created:issue') {
    return true;
  }
  const items = event?.changelog?.items;
  if (!Array.isArray(items)) {
    return true;
  }
  return items.some((item) => {
    const field = typeof item?.field === 'string' ? item.field.trim().toLowerCase() : '';
    const fieldId = typeof item?.fieldId === 'string' ? item.fieldId.trim().toLowerCase() : '';
    if (field !== 'summary' && fieldId !== 'summary') {
      return false;
    }
    if (typeof item.fromString === 'string' && typeof item.toString === 'string') {
      return item.fromString !== item.toString;
    }
    return true;
  });
}

function evaluateGateTargetAndBlast(
  issueKey: string,
  summary: string | undefined,
  dataset: BlastRadiusInput,
): { verdict: WorkflowValidatorResult; blast: BlastRadiusResult | null } {
  if (dataset.lots.length === 0) {
    return { verdict: { result: true }, blast: null };
  }

  const normalizedKey = issueKey.trim().toUpperCase();
  const linkedArtifact = dataset.artifacts.find(
    (a) => a.kind === 'JIRA_ISSUE' && a.externalKey.toUpperCase() === normalizedKey,
  );

  let targetLotId: string | undefined;
  let linkedLotCount = 0;
  let hasMissingLinkedTarget = false;
  if (linkedArtifact) {
    const linkedEdges = dataset.edges.filter(
      (e) => e.targetId === linkedArtifact.id && e.relation === 'TRACKED_IN_JIRA',
    );
    linkedLotCount = linkedEdges.length;
    targetLotId = linkedEdges[0]?.sourceId;
    hasMissingLinkedTarget = linkedEdges.some(
      (e) =>
        !dataset.lots.some((l) => l.id === e.sourceId) &&
        !dataset.assemblies.some((a) => a.id === e.sourceId),
    );
  }

  if (!targetLotId && summary) {
    targetLotId = matchLotMentionInText(summary, dataset.lots)?.id;
  }

  if (!targetLotId) {
    return { verdict: { result: true }, blast: null };
  }

  if (hasMissingLinkedTarget) {
    return {
      verdict: {
        result: false,
        errorMessage: `Blocked by RecallTwin Release Gate: linked release record for ${issueKey} could not be loaded; release safety is indeterminate.`,
      },
      blast: null,
    };
  }

  const rootId = linkedArtifact && linkedLotCount > 1 ? linkedArtifact.id : targetLotId;
  const rootExists =
    dataset.lots.some((l) => l.id === rootId) ||
    dataset.assemblies.some((a) => a.id === rootId) ||
    dataset.suppliers.some((s) => s.id === rootId) ||
    dataset.artifacts.some((a) => a.id === rootId);
  if (!rootExists) {
    return {
      verdict: {
        result: false,
        errorMessage: `Blocked by RecallTwin Release Gate: linked release record for ${issueKey} could not be loaded; release safety is indeterminate.`,
      },
      blast: null,
    };
  }

  const blast = computeBlastRadius({ ...dataset, rootId });
  const quarantined = blast.affectedLots.filter((l) => l.status === 'QUARANTINED');
  if (quarantined.length > 0) {
    const batchSummary = quarantined
      .slice(0, 3)
      .map((l) => `${l.lotCode} (${l.partName})`)
      .join(', ');
    return {
      verdict: {
        result: false,
        errorMessage: `Blocked by RecallTwin Release Gate: ${batchSummary} is currently on release hold.`,
      },
      blast,
    };
  }
  if (blast.truncated) {
    return {
      verdict: {
        result: false,
        errorMessage: `Blocked by RecallTwin Release Gate: dependency traversal for ${issueKey} was incomplete (${blast.truncationReason ?? 'graph limit reached'}); release safety is indeterminate.`,
      },
      blast,
    };
  }
  return { verdict: { result: true }, blast };
}

/**
 * Pure workflow transition gate evaluator for a Jira issue against the current component lot graph.
 */
export function evaluateIssueReleaseGate(
  issueKey: string,
  summary: string,
  dataset: BlastRadiusInput,
): WorkflowValidatorResult {
  return evaluateGateTargetAndBlast(issueKey, summary, dataset).verdict;
}

/**
 * Read-only release-gate evaluator for Jira UI surfaces. Reuses the same target,
 * blast-radius, truncation, and vulnerability policy semantics as workflow validation
 * without emitting audit events or returning a false green status on errors.
 */
export async function evaluateIssueReleaseGatePreview(params: {
  projectKey: string;
  issueKey: string;
  dataset: BlastRadiusInput;
  summary?: string;
  safePolicyRead?: SafeVulnerabilityPolicyRead;
}): Promise<IssueReleaseGateEvaluation | undefined> {
  const safePolicy = params.safePolicyRead ?? (await readVulnerabilityGatePolicySafe(params.projectKey));
  const emptyCounts = { affected: 0, unknown: 0, fixed: 0, notAffected: 0 };
  try {
    const normalizedIssueKey = params.issueKey.trim().toUpperCase();
    const projectNorm = normalizeProjectKey(params.projectKey);
    if (!normalizedIssueKey || projectNorm === 'GLOBAL' || !/^[A-Z][A-Z0-9_]{0,19}$/.test(projectNorm)) {
      return {
        status: 'UNAVAILABLE',
        reason: 'Valid Jira project and issue context are required to evaluate release gate status.',
        warnings: [],
        vulnerabilityCounts: emptyCounts,
        findingsTruncated: false,
        policyMode: safePolicy.policy.mode,
        policyCorrupt: safePolicy.policyCorrupt,
        ...(safePolicy.policyError ? { policyError: safePolicy.policyError } : {}),
      };
    }
    if (params.dataset.lots.length === 0) {
      return undefined;
    }

    const linkedLookup = await findLinkedArtifactScopeByIssueKey(normalizedIssueKey, projectNorm);
    if (linkedLookup.status === 'AMBIGUOUS') {
      const sameProjectOnly =
        linkedLookup.projectKeys.length === 1 && linkedLookup.projectKeys[0] === projectNorm;
      const scopeHint = sameProjectOnly
        ? `across duplicate artifacts in active project ${projectNorm}`
        : `outside unique active project ${projectNorm}`;
      return {
        status: 'BLOCKED',
        reason: `Blocked by RecallTwin Release Gate: ambiguous artifact links for ${normalizedIssueKey} ${scopeHint}. Re-link issue cleanly to the active project release.`,
        warnings: [],
        vulnerabilityCounts: emptyCounts,
        findingsTruncated: false,
        policyMode: safePolicy.policy.mode,
        policyCorrupt: safePolicy.policyCorrupt,
        ...(safePolicy.policyError ? { policyError: safePolicy.policyError } : {}),
      };
    }
    if (linkedLookup.status === 'CROSS_PROJECT_UNVERIFIED') {
      return {
        status: 'BLOCKED',
        reason: `Blocked by RecallTwin Release Gate: ${normalizedIssueKey} has no linked artifact in active project ${projectNorm}, and cross-project resolution requires immutable Jira issue ID mapping.`,
        warnings: [],
        vulnerabilityCounts: emptyCounts,
        findingsTruncated: false,
        policyMode: safePolicy.policy.mode,
        policyCorrupt: safePolicy.policyCorrupt,
        ...(safePolicy.policyError ? { policyError: safePolicy.policyError } : {}),
      };
    }

    const evaluated = evaluateGateTargetAndBlast(normalizedIssueKey, params.summary, params.dataset);
    if (linkedLookup.status === 'NOT_FOUND' && evaluated.verdict.result && !evaluated.blast) {
      return undefined;
    }

    const vulnEval =
      evaluated.blast && evaluated.blast.affectedLots.length > 0
        ? await evaluateLotsVulnerabilityPolicy({
            projectKey: projectNorm,
            lotIds: evaluated.blast.affectedLots.map((l) => l.id),
            policy: safePolicy.policy,
            failOpenOnCorruptPolicyReadOnly: true,
          })
        : null;

    let status: IssueReleaseGateEvaluation['status'] = 'CLEARED';
    let reason: string | null = null;
    if (!evaluated.verdict.result) {
      status = evaluated.blast?.truncated || !evaluated.blast ? 'INDETERMINATE' : 'BLOCKED';
      reason = evaluated.verdict.errorMessage ?? 'Blocked by RecallTwin Release Gate.';
    } else if (safePolicy.policyCorrupt) {
      status = 'BLOCKED';
      reason = `Blocked by RecallTwin Release Gate: stored vulnerability policy for project ${projectNorm} is corrupted or unsupported; repair policy before releasing.`;
    } else if (safePolicy.policy.mode === 'ENFORCE_POLICY' && vulnEval?.blocked) {
      status = vulnEval.findingsTruncated && vulnEval.blockedFindings.length === 0 ? 'INDETERMINATE' : 'BLOCKED';
      reason = `Blocked by RecallTwin Release Gate: active vulnerability policy violation (${vulnEval.blockReason ?? 'policy blocked'}).`;
    }

    const warnings: string[] = [];
    if (safePolicy.policyCorrupt && !evaluated.verdict.result) {
      warnings.push(
        `Stored vulnerability policy for project ${projectNorm} is corrupted or unsupported (${safePolicy.policyError ?? 'invalid policy'}).`,
      );
    }
    if (evaluated.blast?.truncated && status === 'BLOCKED') {
      warnings.push(
        `Dependency traversal incomplete (${evaluated.blast.truncationReason ?? 'graph limit reached'}); release safety beyond inspected nodes is unverified.`,
      );
    }
    if (vulnEval?.warningSummary) {
      warnings.push(
        safePolicy.policy.mode === 'ADVISORY_WARNING'
          ? `Advisory warnings (non-blocking): ${vulnEval.warningSummary}`
          : `Vulnerability warnings: ${vulnEval.warningSummary}`,
      );
    }
    if (!evaluated.verdict.result && safePolicy.policy.mode === 'ENFORCE_POLICY' && vulnEval?.blocked && vulnEval.blockReason) {
      warnings.push(`Active vulnerability policy violation: ${vulnEval.blockReason}`);
    }
    if (vulnEval?.findingsTruncated && status === 'CLEARED') {
      warnings.push(
        `Vulnerability finding lookup truncated (${vulnEval.findingsTruncationReason ?? 'query limit reached'}).`,
      );
    }

    return {
      status,
      reason,
      warnings,
      vulnerabilityCounts: vulnEval?.counts ?? emptyCounts,
      findingsTruncated: Boolean(vulnEval?.findingsTruncated),
      policyMode: safePolicy.policy.mode,
      policyCorrupt: safePolicy.policyCorrupt,
      ...(safePolicy.policyError ? { policyError: safePolicy.policyError } : {}),
    };
  } catch {
    return {
      status: 'UNAVAILABLE',
      reason: 'RecallTwin Release Gate status is currently unavailable; verify storage connectivity before releasing.',
      warnings: [],
      vulnerabilityCounts: emptyCounts,
      findingsTruncated: false,
      policyMode: safePolicy.policy.mode,
      policyCorrupt: safePolicy.policyCorrupt,
      ...(safePolicy.policyError ? { policyError: safePolicy.policyError } : {}),
    };
  }
}

/**
 * Jira workflow validator enforcing release blocks before closing release-linked tickets.
 */
export async function validateReleaseGateTransition(
  event: WorkflowValidatorEvent,
): Promise<WorkflowValidatorResult> {
  try {
    const issueKey = event?.issue?.key?.trim().toUpperCase();
    const summary = event?.issue?.fields?.summary ?? '';
    if (!issueKey) {
      return { result: true };
    }
    const { explicitProjectKey, targetProjectKey, invalidExplicitProject } = resolveAuthoritativeEventProject(event);
    if (invalidExplicitProject) {
      return {
        result: false,
        errorMessage: `Blocked by RecallTwin Release Gate: invalid or non-Jira project context for ${issueKey}. Valid project context is required.`,
      };
    }
    const effectiveProjectKey = explicitProjectKey ?? targetProjectKey;
    const linkedLookup = await findLinkedArtifactScopeByIssueKey(issueKey, effectiveProjectKey);
    if (linkedLookup.status === 'AMBIGUOUS') {
      const sameProjectOnly =
        Boolean(effectiveProjectKey) &&
        linkedLookup.projectKeys.length === 1 &&
        linkedLookup.projectKeys[0] === effectiveProjectKey;
      const scopeHint = sameProjectOnly
        ? `across duplicate artifacts in active project ${effectiveProjectKey}`
        : effectiveProjectKey
          ? `outside unique active project ${effectiveProjectKey}`
          : 'without verifiable active project scope';
      return {
        result: false,
        errorMessage: `Blocked by RecallTwin Release Gate: ambiguous artifact links for ${issueKey} ${scopeHint}. Re-link issue cleanly to the active project release.`,
      };
    }
    if (linkedLookup.status === 'CROSS_PROJECT_UNVERIFIED') {
      return {
        result: false,
        errorMessage: effectiveProjectKey
          ? `Blocked by RecallTwin Release Gate: ${issueKey} has no linked artifact in active project ${effectiveProjectKey}, and cross-project resolution requires immutable Jira issue ID mapping.`
          : `Blocked by RecallTwin Release Gate: ${issueKey} matched an artifact without authoritative project context; cross-project resolution requires immutable Jira issue ID mapping.`,
      };
    }

    let activeProjectKey = effectiveProjectKey ?? 'GLOBAL';
    let resolvedId: string | null = null;
    if (linkedLookup.status === 'UNIQUE') {
      activeProjectKey = linkedLookup.projectKey;
      resolvedId = linkedLookup.artifactId;
    } else {
      resolvedId = await resolveNodeIdByQuery(issueKey, activeProjectKey);
    }
    const dataset = await loadGraphDataset(resolvedId ?? issueKey, activeProjectKey);
    const evaluated = evaluateGateTargetAndBlast(issueKey, summary, dataset);
    let verdict = evaluated.verdict;

    if (
      verdict.result &&
      activeProjectKey !== 'GLOBAL' &&
      evaluated.blast &&
      evaluated.blast.affectedLots.length > 0
    ) {
      const policy = await getVulnerabilityGatePolicy(activeProjectKey);
      if (policy.mode === 'ENFORCE_POLICY') {
        const vulnEval = await evaluateLotsVulnerabilityPolicy({
          projectKey: activeProjectKey,
          lotIds: evaluated.blast.affectedLots.map((l) => l.id),
          policy,
        });
        if (vulnEval.blocked) {
          verdict = {
            result: false,
            errorMessage: `Blocked by RecallTwin Release Gate: active vulnerability policy violation (${vulnEval.blockReason ?? 'policy blocked'}).`,
          };
        }
      }
    }

    if (dataset.lots.length > 0 && (resolvedId || !verdict.result)) {
      const trackedEdge = resolvedId
        ? dataset.edges.find((e) => e.targetId === resolvedId && e.relation === 'TRACKED_IN_JIRA')
        : undefined;
      const targetLot =
        (trackedEdge ? dataset.lots.find((l) => l.id === trackedEdge.sourceId) : undefined) ??
        (resolvedId ? dataset.lots.find((l) => l.id === resolvedId) : undefined) ??
        matchLotMentionInText(summary, dataset.lots);
      if (targetLot) {
        await recordAuditEvent(
          targetLot.id,
          'jira-workflow-gate',
          verdict.result ? 'WORKFLOW_GATE_PASSED' : 'WORKFLOW_GATE_BLOCKED',
          verdict.result
            ? `Workflow transition cleared for ${issueKey} (${targetLot.lotCode})`
            : (verdict.errorMessage ?? `Blocked Jira transition on ${issueKey} (${targetLot.lotCode})`).slice(0, 480),
          activeProjectKey,
        );
      }
    }
    return verdict;
  } catch (err) {
    if (err instanceof CorruptVulnerabilityPolicyError) {
      return {
        result: false,
        errorMessage: `Blocked by RecallTwin Release Gate: stored vulnerability policy for project ${err.projectKey} is corrupted or unsupported; repair policy before releasing.`,
      };
    }
    if (isMissingTableError(err)) {
      return { result: true };
    }
    console.warn('[RecallTwin] Workflow validator read failure (fail-closed)', {
      msg: err instanceof Error ? err.message : 'unknown error',
    });
    return {
      result: false,
      errorMessage: 'RecallTwin Release Gate could not verify release status due to a temporary storage error; retry transition.',
    };
  }
}

/**
 * Event-driven Jira issue listener auto-linking issues referencing registered package releases.
 */
export async function onJiraIssueCreatedTrigger(
  event: IssueCreatedTriggerEvent,
): Promise<{ linked: boolean; issueKey?: string; lotCode?: string }> {
  try {
    const rawIssueKey = event?.issue?.key;
    const summary = event?.issue?.fields?.summary ?? '';
    if (typeof rawIssueKey !== 'string' || /\s/.test(rawIssueKey) || !summary || !shouldEvaluateIssueTrigger(event)) {
      return { linked: false };
    }
    let issueKey: string;
    try {
      issueKey = assertJiraIssueKey(assertSafeId(rawIssueKey.toUpperCase(), 'issueKey'));
    } catch {
      return { linked: false };
    }

    const { targetProjectKey, invalidExplicitProject } = resolveAuthoritativeEventProject(event);
    if (invalidExplicitProject || !targetProjectKey) {
      return { linked: false };
    }
    const projectKey = targetProjectKey;
    const lotCandidates = await listProjectLotMatchCandidates(projectKey);
    if (lotCandidates.length === 0) {
      return { linked: false };
    }

    const matchedLot = matchLotMentionInText(summary, lotCandidates);
    if (!matchedLot) {
      return { linked: false };
    }

    const existingArtId = await findProjectJiraArtifactIdByIssueKey(issueKey, projectKey);
    if (existingArtId) {
      return { linked: false, issueKey, lotCode: matchedLot.lotCode };
    }

    const artId = buildScopedJiraArtifactId(projectKey, issueKey);
    await upsertArtifact(
      {
        id: artId,
        kind: 'JIRA_ISSUE',
        externalKey: issueKey,
        title: summary.slice(0, 140),
        status: 'OPEN',
        url: `/browse/${issueKey}`,
      },
      projectKey,
    );
    await upsertEdge(
      {
        sourceId: matchedLot.id,
        targetId: artId,
        relation: 'TRACKED_IN_JIRA',
      },
      projectKey,
    );
    await recordAuditEvent(
      matchedLot.id,
      event?.atlassianId?.trim() || 'jira-event-trigger',
      'JIRA_LINKED',
      `Auto-linked Jira issue ${issueKey} mentioning ${matchedLot.lotCode}`,
      projectKey,
    );

    return { linked: true, issueKey, lotCode: matchedLot.lotCode };
  } catch (err) {
    console.warn('[RecallTwin] Issue event trigger error', {
      msg: err instanceof Error ? err.message : 'unknown error',
    });
    return { linked: false };
  }
}
