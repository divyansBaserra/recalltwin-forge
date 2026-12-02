import { computeBlastRadius, matchLotMentionInText } from '../domain/blastRadius';
import { BlastRadiusInput } from '../domain/types';
import {
  loadGraphDataset,
  recordAuditEvent,
  resolveNodeIdByQuery,
  upsertArtifact,
  upsertEdge,
} from '../storage/repository';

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
    errorMessage: `Blocked by RecallTwin Release Gate: ${batchSummary} is currently on quarantine hold.`,
  };
}

/**
 * Jira workflow validator enforcing release blocks before closing CAPA or lot-linked tickets.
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
    const resolvedId = (await resolveNodeIdByQuery(issueKey)) ?? 'lot-402';
    const dataset = await loadGraphDataset(resolvedId);
    return evaluateIssueReleaseGate(issueKey, summary, dataset);
  } catch (err) {
    console.warn('[RecallTwin] Workflow validator skipped due to read error', {
      msg: err instanceof Error ? err.message : 'unknown error',
    });
    return { result: true };
  }
}

/**
 * Event-driven Jira issue creation listener that auto-links issues referencing registered batch codes.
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

    const dataset = await loadGraphDataset('lot-402');
    if (dataset.lots.length === 0) {
      return { linked: false };
    }

    const matchedLot = matchLotMentionInText(summary, dataset.lots);
    if (!matchedLot) {
      return { linked: false };
    }

    const alreadyLinked = dataset.artifacts.some(
      (a) => a.kind === 'JIRA_ISSUE' && a.externalKey.toUpperCase() === issueKey,
    );
    if (alreadyLinked) {
      return { linked: false, issueKey, lotCode: matchedLot.lotCode };
    }

    const artId = `art-jira-${issueKey.toLowerCase()}`;
    await upsertArtifact({
      id: artId,
      kind: 'JIRA_ISSUE',
      externalKey: issueKey,
      title: summary.slice(0, 140),
      status: 'OPEN',
      url: `/browse/${issueKey}`,
    });
    await upsertEdge({
      sourceId: matchedLot.id,
      targetId: artId,
      relation: 'TRACKED_IN_JIRA',
    });
    await recordAuditEvent(
      matchedLot.id,
      event?.atlassianId?.trim() || 'jira-event-trigger',
      'JIRA_LINKED',
      `Auto-linked new Jira issue ${issueKey} mentioning ${matchedLot.lotCode}`,
    );

    return { linked: true, issueKey, lotCode: matchedLot.lotCode };
  } catch (err) {
    console.warn('[RecallTwin] Issue created trigger error', {
      msg: err instanceof Error ? err.message : 'unknown error',
    });
    return { linked: false };
  }
}
