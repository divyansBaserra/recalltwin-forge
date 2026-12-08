import { computeBlastRadius, matchLotMentionInText } from '../domain/blastRadius';
import { BlastRadiusInput } from '../domain/types';
import { normalizeProjectKey } from '../domain/validation';
import {
  isMissingTableError,
  loadGraphDataset,
  recordAuditEvent,
  resolveNodeIdByQuery,
  upsertArtifact,
  upsertEdge,
} from '../storage/repository';

function projectFromIssueKey(issueKey?: string): string {
  if (!issueKey) return 'GLOBAL';
  const prefix = issueKey.split('-')[0];
  return normalizeProjectKey(prefix);
}

export interface WorkflowValidatorEvent {
  issue?: {
    key?: string;
    fields?: {
      summary?: string;
    };
  };
}

export interface WorkflowValidatorResult {
  result: boolean;
  errorMessage?: string;
}

export interface IssueCreatedTriggerEvent {
  issue?: {
    key?: string;
    fields?: {
      summary?: string;
    };
  };
  atlassianId?: string;
}

/**
 * Pure workflow transition gate evaluator for a Jira issue against the current component lot graph.
 */
export function evaluateIssueReleaseGate(
  issueKey: string,
  summary: string,
  dataset: BlastRadiusInput,
): WorkflowValidatorResult {
  if (dataset.lots.length === 0) {
    return { result: true };
  }

  const normalizedKey = issueKey.trim().toUpperCase();
  const linkedArtifact = dataset.artifacts.find(
    (a) => a.kind === 'JIRA_ISSUE' && a.externalKey.toUpperCase() === normalizedKey,
  );

  let targetLotId: string | undefined;
  if (linkedArtifact) {
    const linkedEdge = dataset.edges.find(
      (e) => e.targetId === linkedArtifact.id && e.relation === 'TRACKED_IN_JIRA',
    );
    targetLotId = linkedEdge?.sourceId;
  }

  if (!targetLotId && summary) {
    targetLotId = matchLotMentionInText(summary, dataset.lots)?.id;
  }

  if (!targetLotId) {
    return { result: true };
  }

  const blast = computeBlastRadius({ ...dataset, rootId: targetLotId });
  const quarantined = blast.affectedLots.filter((l) => l.status === 'QUARANTINED');
  if (quarantined.length === 0) {
    return { result: true };
  }

  const batchSummary = quarantined
    .slice(0, 3)
    .map((l) => `${l.lotCode} (${l.partName})`)
    .join(', ');
  return {
    result: false,
    errorMessage: `Blocked by RecallTwin Release Gate: ${batchSummary} is currently on release hold.`,
  };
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
    const projectKey = projectFromIssueKey(issueKey);
    const resolvedId = await resolveNodeIdByQuery(issueKey, projectKey);
    const dataset = await loadGraphDataset(resolvedId ?? issueKey, projectKey);
    const verdict = evaluateIssueReleaseGate(issueKey, summary, dataset);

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
            : `Blocked Jira transition on ${issueKey} (${targetLot.lotCode} is QUARANTINED)`,
          projectKey,
        );
      }
    }
    return verdict;
  } catch (err) {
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
    const issueKey = event?.issue?.key?.trim().toUpperCase();
    const summary = event?.issue?.fields?.summary ?? '';
    if (!issueKey || !summary) {
      return { linked: false };
    }

    const projectKey = projectFromIssueKey(issueKey);
    const dataset = await loadGraphDataset(issueKey, projectKey);
    if (dataset.lots.length === 0) {
      return { linked: false };
    }

    const matchedLot = matchLotMentionInText(summary, dataset.lots);
    if (!matchedLot) {
      return { linked: false };
    }

    const existingArt = dataset.artifacts.find(
      (a) => a.kind === 'JIRA_ISSUE' && a.externalKey.toUpperCase() === issueKey,
    );
    if (existingArt) {
      return { linked: false, issueKey, lotCode: matchedLot.lotCode };
    }

    const artId = `art-jira-${issueKey.toLowerCase()}`;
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
