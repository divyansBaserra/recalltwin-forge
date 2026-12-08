import { computeBlastRadius, matchLotMentionInText, simulateMitigation } from '../domain/blastRadius';
import { computePrecisionRecallTelemetry } from '../domain/reliabilityEngine';
import {
  assertJiraIssueKey,
  assertLotStatus,
  assertNonEmptyText,
  assertSafeId,
  ValidationError,
} from '../domain/validation';
import {
  loadGraphDataset,
  resolveNodeIdByQuery,
  updateLotStatus,
} from '../storage/repository';
import {
  fetchJiraIssueSummary,
  postClearanceComment,
  publishConfluenceDossier,
} from '../services/atlassianSync';
import { recordPublishedDossierArtifact } from '../services/lotService';
import { fetchTeamworkContext, syncLotsToTeamworkGraph } from '../services/twgService';

interface ActionPayload {
  input?: Record<string, unknown>;
  context?: {
    cloudId?: string;
    extension?: { issueKey?: string; projectKey?: string };
    principal?: { accountId?: string };
  };
  [key: string]: unknown;
}

interface ActionResult {
  success: boolean;
  message: string;
  data?: unknown;
}

function readInputString(payload: ActionPayload, key: string): unknown {
  return payload.input?.[key] ?? payload[key];
}

function requireAuthenticatedActor(payload: ActionPayload): string {
  const accountId = payload.context?.principal?.accountId;
  if (typeof accountId !== 'string' || accountId.trim().length === 0) {
    throw new ValidationError('Authenticated principal accountId is required for mutating actions');
  }
  return accountId.trim();
}

function handleActionError(err: unknown): ActionResult {
  if (err instanceof ValidationError) {
    return { success: false, message: `Validation failed: ${err.message}` };
  }
  const msg = err instanceof Error ? err.message : 'Unexpected execution error';
  return { success: false, message: msg };
}

export async function traceLotBlastRadiusAction(payload: ActionPayload): Promise<ActionResult> {
  try {
    const projectKey = payload.context?.extension?.projectKey;
    const rawTarget = readInputString(payload, 'targetId') ?? payload.context?.extension?.issueKey;
    const targetInput = typeof rawTarget === 'string' ? rawTarget.trim() : rawTarget;
    const targetText = assertSafeId(assertNonEmptyText(targetInput, 'targetId', 64), 'targetId');
    const resolvedId = (await resolveNodeIdByQuery(targetText, projectKey)) ?? targetText;
    const dataset = await loadGraphDataset(resolvedId, projectKey);
    if (dataset.lots.length === 0 && dataset.artifacts.length === 0) {
      return {
        success: false,
        message: 'No package releases found yet in RecallTwin. Initialize the sample dataset or register a package release first.',
      };
    }
    const blast = computeBlastRadius(dataset);
    const rootLot = dataset.lots.find((l) => l.id === blast.rootId) ?? blast.affectedLots[0];
    const telemetry = rootLot
      ? computePrecisionRecallTelemetry(rootLot, dataset, blast)
      : undefined;

    return {
      success: true,
      message: telemetry
        ? `Dependency impact for ${targetText}: severity ${blast.containmentRiskScore}/100, FMEA RPN ${telemetry.fmea.rpn} (S${telemetry.fmea.severityScore}/O${telemetry.fmea.occurrenceScore}/D${telemetry.fmea.detectionScore}), mirror buffer ${telemetry.fmea.bufferHours}h, ${blast.unitsAtRisk} deployments across ${blast.affectedAssemblies.length} services.`
        : `Dependency impact for ${targetText}: severity ${blast.containmentRiskScore}/100, ${blast.unitsAtRisk} deployments affected across ${blast.affectedAssemblies.length} services.`,
      data: telemetry ? { ...blast, telemetry } : blast,
    };
  } catch (err) {
    return handleActionError(err);
  }
}

export async function simulateQuarantineAction(payload: ActionPayload): Promise<ActionResult> {
  try {
    const projectKey = payload.context?.extension?.projectKey;
    const rawLot = readInputString(payload, 'lotId');
    const rawScenario = readInputString(payload, 'scenario');
    const lotInput = typeof rawLot === 'string' ? rawLot.trim() : rawLot;
    const lotText = assertSafeId(assertNonEmptyText(lotInput, 'lotId', 64), 'lotId');
    const scenarioStr = assertNonEmptyText(rawScenario, 'scenario', 32).toUpperCase();

    if (scenarioStr !== 'QUARANTINE_NOW' && scenarioStr !== 'DELAYED_RECALL' && scenarioStr !== 'REROUTE_BACKUP') {
      throw new ValidationError('scenario must be QUARANTINE_NOW, DELAYED_RECALL, or REROUTE_BACKUP');
    }

    const resolvedId = (await resolveNodeIdByQuery(lotText, projectKey)) ?? lotText;
    const dataset = await loadGraphDataset(resolvedId, projectKey);
    if (dataset.lots.length === 0) {
      return {
        success: false,
        message: 'No package releases found yet in RecallTwin. Initialize the sample dataset or register a package release first.',
      };
    }
    const baseline = computeBlastRadius(dataset);
    const delta = simulateMitigation(baseline, dataset.lots, dataset.suppliers, {
      scenario: scenarioStr,
      targetLotId: resolvedId,
    });
    const targetLot = dataset.lots.find((l) => l.id === resolvedId);
    const telemetry = targetLot
      ? computePrecisionRecallTelemetry(targetLot, dataset, baseline)
      : undefined;
    return {
      success: true,
      message: telemetry
        ? `${delta.summary} (Single-Registry Risk: ${telemetry.fmea.spofRiskPct}%, Mirror Buffer: ${telemetry.fmea.bufferHours}h).`
        : delta.summary,
      data: telemetry ? { ...delta, fmea: telemetry.fmea, exposureCurve: telemetry.exposureCurve } : delta,
    };
  } catch (err) {
    return handleActionError(err);
  }
}

export async function checkLotClearanceAction(payload: ActionPayload): Promise<ActionResult> {
  try {
    const rawKey = readInputString(payload, 'issueKey') ?? payload.context?.extension?.issueKey;
    const normalizedKey = typeof rawKey === 'string' ? rawKey.trim().toUpperCase() : rawKey;
    const issueKey = assertJiraIssueKey(normalizedKey);
    const projectKey = payload.context?.extension?.projectKey ?? issueKey.split('-')[0];
    const resolvedId = await resolveNodeIdByQuery(issueKey, projectKey);
    if (!resolvedId) {
      const baseline = await loadGraphDataset(issueKey, projectKey);
      let summaryRow: { key: string; summary: string; status: string; url: string } | null = null;
      try {
        summaryRow = await fetchJiraIssueSummary(issueKey);
      } catch {
        summaryRow = null;
      }
      const suggestedLot = summaryRow ? matchLotMentionInText(summaryRow.summary, baseline.lots) : null;
      if (suggestedLot) {
        const blocked = suggestedLot.status === 'QUARANTINED';
        return {
          success: true,
          message: `Unlinked issue ${issueKey} references ${suggestedLot.lotCode} (${suggestedLot.status}) in its Jira summary. Link it via RecallTwin Release Gate before release.`,
          data: {
            issueKey,
            cleared: !blocked,
            linked: false,
            suggestedLot: {
              id: suggestedLot.id,
              lotCode: suggestedLot.lotCode,
              status: suggestedLot.status,
            },
            blockedLots: blocked ? [suggestedLot] : [],
          },
        };
      }
      return {
        success: true,
        message: `Issue ${issueKey} has no linked package releases in RecallTwin; default status CLEARED.`,
        data: { issueKey, cleared: true, linked: false, blockedLots: [] },
      };
    }
    const dataset = await loadGraphDataset(resolvedId, projectKey);
    const blast = computeBlastRadius(dataset);
    const blockedLots = blast.affectedLots.filter((l) => l.status === 'QUARANTINED');
    const cleared = blockedLots.length === 0;
    return {
      success: true,
      message: cleared
        ? `Release CLEARED for ${issueKey} (${blast.affectedLots.length} linked releases checked).`
        : `Release BLOCKED for ${issueKey}: ${blockedLots.map((l) => l.lotCode).join(', ')} is on RELEASE HOLD.`,
      data: { issueKey, cleared, containmentRiskScore: blast.containmentRiskScore, blockedLots },
    };
  } catch (err) {
    return handleActionError(err);
  }
}

export async function recommendUnloadedSmeAction(payload: ActionPayload): Promise<ActionResult> {
  try {
    const accountId = payload.context?.principal?.accountId ?? '';
    const cloudId = payload.context?.cloudId ?? '';
    const rawProject = readInputString(payload, 'projectKey') ?? payload.context?.extension?.projectKey;
    const projectKey = typeof rawProject === 'string' && rawProject.trim() ? rawProject.trim().slice(0, 20) : undefined;
    const snapshot = await fetchTeamworkContext(accountId, cloudId, projectKey);
    const top = snapshot.rankedSmes[0];
    return {
      success: true,
      message: top
        ? `Recommended SME: ${top.displayName} (score ${top.suitabilityScore}/100, ${top.rationale}) via ${snapshot.source}.`
        : 'No candidate SMEs found on site.',
      data: snapshot,
    };
  } catch (err) {
    return handleActionError(err);
  }
}

export async function setLotQuarantineAction(payload: ActionPayload): Promise<ActionResult> {
  try {
    const actorId = requireAuthenticatedActor(payload);
    const projectKey = payload.context?.extension?.projectKey;
    const rawLot = readInputString(payload, 'lotId');
    const lotInput = typeof rawLot === 'string' ? rawLot.trim() : rawLot;
    const status = assertLotStatus(readInputString(payload, 'status'));
    const reason = assertNonEmptyText(readInputString(payload, 'reason'), 'reason', 400);
    const lotText = assertSafeId(assertNonEmptyText(lotInput, 'lotId', 64), 'lotId');
    const resolvedId = (await resolveNodeIdByQuery(lotText, projectKey)) ?? lotText;

    const updated = await updateLotStatus(resolvedId, status, actorId, reason, projectKey);
    if (!updated) {
      return { success: false, message: `Package release not found: ${lotText}` };
    }

    const issueKey = payload.context?.extension?.issueKey;
    if (issueKey) {
      await postClearanceComment(
        issueKey,
        `[RecallTwin] Package release ${updated.lotCode} updated to ${updated.status} by ${actorId}. Reason: ${reason}`,
      );
    }
    const twgSync = await syncLotsToTeamworkGraph([updated]);
    return {
      success: true,
      message: `Release ${updated.lotCode} is now ${updated.status}. ${twgSync.message}`,
      data: { lot: updated, twgSync },
    };
  } catch (err) {
    return handleActionError(err);
  }
}

export async function publishCapaDossierAction(payload: ActionPayload): Promise<ActionResult> {
  try {
    const actorId = requireAuthenticatedActor(payload);
    const projectKey = payload.context?.extension?.projectKey;
    const rawLot = readInputString(payload, 'lotId');
    const lotInput = typeof rawLot === 'string' ? rawLot.trim() : rawLot;
    const lotText = assertSafeId(assertNonEmptyText(lotInput, 'lotId', 64), 'lotId');
    const resolvedId = (await resolveNodeIdByQuery(lotText, projectKey)) ?? lotText;
    const rawSpace = readInputString(payload, 'spaceKey');
    const spaceKey = typeof rawSpace === 'string' && rawSpace.trim() ? rawSpace.trim().slice(0, 32) : undefined;

    const dataset = await loadGraphDataset(resolvedId, projectKey);
    const lot = dataset.lots.find((l) => l.id === resolvedId);
    if (!lot) {
      return { success: false, message: `Package release not found: ${lotText}` };
    }
    const blast = computeBlastRadius(dataset);
    const telemetry = computePrecisionRecallTelemetry(lot, dataset, blast);
    const result = await publishConfluenceDossier(lot, blast, spaceKey, telemetry);
    if (result.published && result.page) {
      await recordPublishedDossierArtifact({
        lotId: lot.id,
        actorAccountId: actorId,
        pageId: result.page.id,
        pageTitle: result.page.title,
        pageUrl: result.page.url,
        sourceNote: 'via Rovo',
        linkedJiraKeys: blast.affectedArtifacts.filter((a) => a.kind === 'JIRA_ISSUE').map((a) => a.externalKey),
        projectKey,
      });
    }
    return {
      success: true,
      message: result.published
        ? `Published Confluence 8D Incident Report: ${result.page?.title}`
        : `Confluence publish unavailable${result.errorReason ? ` (${result.errorReason})` : ''}; generated structured 8D incident markdown report.`,
      data: result,
    };
  } catch (err) {
    return handleActionError(err);
  }
}
