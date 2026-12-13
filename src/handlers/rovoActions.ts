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
  findLinkedArtifactScopeByIssueKey,
  loadGraphDataset,
  resolveNodeIdByQuery,
  updateLotStatus,
} from '../storage/repository';
import {
  fetchJiraIssueSummary,
  postClearanceComment,
  publishConfluenceDossier,
} from '../services/atlassianSync';
import {
  authorizeRovoMutationContext,
  authorizeRovoReadContext,
  authorizeRovoSmeReadContext,
  ForgeRovoRuntimeContext,
  RovoActionPayloadContext,
} from '../services/jiraAuth';
import { recordPublishedDossierArtifact } from '../services/lotService';
import { fetchTeamworkContext, syncLotsToTeamworkGraph } from '../services/twgService';
import { evaluateLotsVulnerabilityPolicy } from '../services/vulnPolicyService';

interface ActionPayload {
  input?: Record<string, unknown>;
  context?: RovoActionPayloadContext;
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

function handleActionError(err: unknown): ActionResult {
  if (err instanceof ValidationError) {
    return { success: false, message: `Validation failed: ${err.message}` };
  }
  const msg = err instanceof Error ? err.message : 'Unexpected execution error';
  return { success: false, message: msg };
}

export async function traceLotBlastRadiusAction(payload: ActionPayload): Promise<ActionResult> {
  try {
    const auth = await authorizeRovoReadContext(payload, 'traceLotBlastRadiusAction');
    const rawTarget = readInputString(payload, 'targetId') ?? auth.issueKey;
    const targetInput = typeof rawTarget === 'string' ? rawTarget.trim() : rawTarget;
    const targetText = assertSafeId(assertNonEmptyText(targetInput, 'targetId', 64), 'targetId');
    const resolvedId = (await resolveNodeIdByQuery(targetText, auth.projectKey)) ?? targetText;
    const dataset = await loadGraphDataset(resolvedId, auth.projectKey);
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
    const vulnEval =
      auth.projectKey !== 'GLOBAL' && blast.affectedLots.length > 0
        ? await evaluateLotsVulnerabilityPolicy({
            projectKey: auth.projectKey,
            lotIds: blast.affectedLots.map((l) => l.id),
            failOpenOnCorruptPolicyReadOnly: true,
          })
        : null;

    const truncationNote = blast.truncated
      ? ` [TRUNCATED: ${blast.truncationReason ?? 'graph limit reached'}]`
      : '';
    const vulnTruncNote = vulnEval?.findingsTruncated
      ? ` [FINDINGS TRUNCATED: ${vulnEval.findingsTruncationReason ?? 'query limit reached'}]`
      : '';
    const policyCorruptNote = vulnEval?.policyCorrupt
      ? ' [POLICY CORRUPT: release gate failing closed until repaired]'
      : '';
    const vulnNote =
      vulnEval && (vulnEval.counts.affected > 0 || vulnEval.counts.unknown > 0)
        ? ` [Findings: ${vulnEval.counts.affected} affected, ${vulnEval.counts.unknown} unknown]`
        : '';
    return {
      success: true,
      message: telemetry
        ? `Dependency impact for ${targetText}: severity ${blast.containmentRiskScore}/100, FMEA RPN ${telemetry.fmea.rpn} (S${telemetry.fmea.severityScore}/O${telemetry.fmea.occurrenceScore}/D${telemetry.fmea.detectionScore}), mirror buffer ${telemetry.fmea.bufferHours}h, ${blast.unitsAtRisk} deployments across ${blast.affectedAssemblies.length} services.${vulnNote}${vulnTruncNote}${policyCorruptNote}${truncationNote}`
        : `Dependency impact for ${targetText}: severity ${blast.containmentRiskScore}/100, ${blast.unitsAtRisk} deployments affected across ${blast.affectedAssemblies.length} services.${vulnNote}${vulnTruncNote}${policyCorruptNote}${truncationNote}`,
      data: {
        ...blast,
        ...(telemetry ? { telemetry } : {}),
        ...(vulnEval ? { vulnerabilityPolicy: vulnEval } : {}),
      },
    };
  } catch (err) {
    return handleActionError(err);
  }
}

export async function simulateQuarantineAction(payload: ActionPayload): Promise<ActionResult> {
  try {
    const auth = await authorizeRovoReadContext(payload, 'simulateQuarantineAction');
    const rawLot = readInputString(payload, 'lotId');
    const rawScenario = readInputString(payload, 'scenario');
    const lotInput = typeof rawLot === 'string' ? rawLot.trim() : rawLot;
    const lotText = assertSafeId(assertNonEmptyText(lotInput, 'lotId', 64), 'lotId');
    const scenarioStr = assertNonEmptyText(rawScenario, 'scenario', 32).toUpperCase();

    if (scenarioStr !== 'QUARANTINE_NOW' && scenarioStr !== 'DELAYED_RECALL' && scenarioStr !== 'REROUTE_BACKUP') {
      throw new ValidationError('scenario must be QUARANTINE_NOW, DELAYED_RECALL, or REROUTE_BACKUP');
    }

    const resolvedId = (await resolveNodeIdByQuery(lotText, auth.projectKey)) ?? lotText;
    const dataset = await loadGraphDataset(resolvedId, auth.projectKey);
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
    const rawKey =
      readInputString(payload, 'issueKey') ??
      payload.context?.extension?.issueKey ??
      payload.context?.jira?.issueKey ??
      payload.context?.extension?.issue?.key ??
      payload.context?.issueKey;
    const normalizedKey = typeof rawKey === 'string' ? rawKey.trim().toUpperCase() : rawKey;
    const issueKey = assertJiraIssueKey(normalizedKey);
    const auth = await authorizeRovoReadContext(payload, 'checkLotClearanceAction', {
      allowCallerIssueResolution: true,
    });
    const effectiveProject = auth.projectKey;
    let projectKey = effectiveProject;
    let resolvedId: string | null = null;

    const linkedLookup = await findLinkedArtifactScopeByIssueKey(issueKey, effectiveProject);
    if (linkedLookup.status === 'AMBIGUOUS') {
      const sameProjectOnly =
        linkedLookup.projectKeys.length === 1 &&
        linkedLookup.projectKeys[0] === effectiveProject;
      const scopeHint = sameProjectOnly
        ? `across duplicate artifacts in active project ${effectiveProject}`
        : `outside unique active project ${effectiveProject}`;
      return {
        success: false,
        message: `Ambiguous Jira issue links found for ${issueKey} ${scopeHint}. Specify the active project or re-link the issue cleanly.`,
      };
    }
    if (linkedLookup.status === 'CROSS_PROJECT_UNVERIFIED') {
      return {
        success: false,
        message: `Release clearance failed closed for ${issueKey}: no linked artifact exists in active project ${effectiveProject}, and cross-project resolution requires immutable Jira issue ID mapping.`,
      };
    }
    if (linkedLookup.status === 'UNIQUE') {
      projectKey = linkedLookup.projectKey;
      resolvedId = linkedLookup.artifactId;
    } else {
      resolvedId = await resolveNodeIdByQuery(issueKey, projectKey);
    }
    if (!resolvedId) {
      const baseline = await loadGraphDataset(issueKey, projectKey);
      let summaryRow: { key: string; summary: string; status: string; url: string; projectKey?: string } | null = null;
      try {
        summaryRow = await fetchJiraIssueSummary(issueKey);
        if (summaryRow?.projectKey && summaryRow.projectKey !== projectKey) {
          summaryRow = null;
        }
      } catch {
        summaryRow = null;
      }
      const suggestedLot = summaryRow ? matchLotMentionInText(summaryRow.summary, baseline.lots) : null;
      if (suggestedLot) {
        const blast = computeBlastRadius({ ...baseline, rootId: suggestedLot.id });
        const blockedLots = blast.affectedLots.filter((l) => l.status === 'QUARANTINED');
        if (blockedLots.length === 0 && blast.truncated) {
          return {
            success: false,
            message: `Release clearance INDETERMINATE for ${issueKey} (${suggestedLot.lotCode}): dependency traversal was incomplete (${blast.truncationReason ?? 'graph limit reached'}).`,
            data: {
              issueKey,
              cleared: false,
              indeterminate: true,
              truncated: true,
              truncationReason: blast.truncationReason,
              linked: false,
              suggestedLot: {
                id: suggestedLot.id,
                lotCode: suggestedLot.lotCode,
                status: suggestedLot.status,
              },
              blockedLots: [],
            },
          };
        }
        const blocked = blockedLots.length > 0;
        const vulnEval =
          projectKey !== 'GLOBAL' && blast.affectedLots.length > 0
            ? await evaluateLotsVulnerabilityPolicy({
                projectKey,
                lotIds: blast.affectedLots.map((l) => l.id),
              })
            : null;
        const policyBlocked = Boolean(vulnEval?.blocked);
        const warningNote =
          !blocked && !policyBlocked && vulnEval?.warningSummary
            ? ` [Advisory warning: ${vulnEval.warningSummary}]`
            : '';
        return {
          success: true,
          message: blocked
            ? `Unlinked issue ${issueKey} references ${suggestedLot.lotCode} with release hold on ${blockedLots.map((l) => l.lotCode).join(', ')}. Link it via RecallTwin Release Gate before release.`
            : policyBlocked
              ? `Unlinked issue ${issueKey} references ${suggestedLot.lotCode} with active vulnerability policy violation (${vulnEval?.blockReason ?? 'policy blocked'}). Link it via RecallTwin Release Gate before release.`
              : `Unlinked issue ${issueKey} references ${suggestedLot.lotCode} (${suggestedLot.status}) in its Jira summary.${warningNote} Link it via RecallTwin Release Gate before release.`,
          data: {
            issueKey,
            cleared: !blocked && !policyBlocked,
            ...(policyBlocked ? { blockedByPolicy: true } : {}),
            linked: false,
            truncated: blast.truncated,
            ...(blast.truncationReason ? { truncationReason: blast.truncationReason } : {}),
            ...(vulnEval ? { vulnerabilityPolicy: vulnEval } : {}),
            suggestedLot: {
              id: suggestedLot.id,
              lotCode: suggestedLot.lotCode,
              status: suggestedLot.status,
            },
            blockedLots,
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
    const rootKnown =
      dataset.lots.some((l) => l.id === resolvedId) ||
      dataset.assemblies.some((a) => a.id === resolvedId) ||
      dataset.suppliers.some((s) => s.id === resolvedId) ||
      dataset.artifacts.some((a) => a.id === resolvedId);
    const hasMissingLinkedSource = dataset.edges.some(
      (e) =>
        e.targetId === resolvedId &&
        e.relation === 'TRACKED_IN_JIRA' &&
        !dataset.lots.some((l) => l.id === e.sourceId) &&
        !dataset.assemblies.some((a) => a.id === e.sourceId),
    );
    if (!rootKnown || hasMissingLinkedSource) {
      return {
        success: false,
        message: `Release clearance INDETERMINATE for ${issueKey}: linked governance record could not be loaded within active graph limits.`,
        data: {
          issueKey,
          cleared: false,
          indeterminate: true,
          truncated: true,
          blockedLots: [],
        },
      };
    }
    const blast = computeBlastRadius(dataset);
    const blockedLots = blast.affectedLots.filter((l) => l.status === 'QUARANTINED');
    if (blockedLots.length === 0 && blast.truncated) {
      return {
        success: false,
        message: `Release clearance INDETERMINATE for ${issueKey}: dependency traversal was incomplete (${blast.truncationReason ?? 'graph limit reached'}); release safety could not be verified.`,
        data: {
          issueKey,
          cleared: false,
          indeterminate: true,
          truncated: true,
          truncationReason: blast.truncationReason,
          containmentRiskScore: blast.containmentRiskScore,
          blockedLots,
        },
      };
    }
    const vulnEval =
      projectKey !== 'GLOBAL' && blast.affectedLots.length > 0
        ? await evaluateLotsVulnerabilityPolicy({
            projectKey,
            lotIds: blast.affectedLots.map((l) => l.id),
          })
        : null;
    const manuallyBlocked = blockedLots.length > 0;
    const policyBlocked = !manuallyBlocked && Boolean(vulnEval?.blocked);
    const cleared = !manuallyBlocked && !policyBlocked;
    const warningNote =
      cleared && vulnEval?.warningSummary ? ` [Advisory warning: ${vulnEval.warningSummary}]` : '';
    return {
      success: true,
      message: manuallyBlocked
        ? `Release BLOCKED for ${issueKey}: ${blockedLots.map((l) => l.lotCode).join(', ')} is on RELEASE HOLD.`
        : policyBlocked
          ? `Release BLOCKED for ${issueKey}: active vulnerability policy violation (${vulnEval?.blockReason ?? 'policy blocked'}).`
          : `Release CLEARED for ${issueKey} (${blast.affectedLots.length} linked releases checked).${warningNote}`,
      data: {
        issueKey,
        cleared,
        ...(policyBlocked ? { blockedByPolicy: true } : {}),
        truncated: blast.truncated,
        ...(blast.truncationReason ? { truncationReason: blast.truncationReason } : {}),
        ...(vulnEval ? { vulnerabilityPolicy: vulnEval } : {}),
        containmentRiskScore: blast.containmentRiskScore,
        blockedLots,
      },
    };
  } catch (err) {
    return handleActionError(err);
  }
}

export async function recommendUnloadedSmeAction(
  payload: ActionPayload,
  runtimeContext?: ForgeRovoRuntimeContext,
): Promise<ActionResult> {
  try {
    const auth = await authorizeRovoSmeReadContext(
      payload,
      'recommendUnloadedSmeAction',
      runtimeContext,
    );
    const cloudId = typeof payload.context?.cloudId === 'string' ? payload.context.cloudId : '';
    const snapshot = await fetchTeamworkContext(auth.actorId, cloudId, auth.projectKey, {
      includeProjectSyncStatus: false,
    });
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

export async function setLotQuarantineAction(
  payload: ActionPayload,
  runtimeContext?: ForgeRovoRuntimeContext,
): Promise<ActionResult> {
  try {
    const auth = await authorizeRovoMutationContext(payload, 'setLotQuarantineAction', runtimeContext);
    const rawLot = readInputString(payload, 'lotId');
    const lotInput = typeof rawLot === 'string' ? rawLot.trim() : rawLot;
    const status = assertLotStatus(readInputString(payload, 'status'));
    const reason = assertNonEmptyText(readInputString(payload, 'reason'), 'reason', 400);
    const lotText = assertSafeId(assertNonEmptyText(lotInput, 'lotId', 64), 'lotId');
    const resolvedId = (await resolveNodeIdByQuery(lotText, auth.projectKey)) ?? lotText;

    const updated = await updateLotStatus(resolvedId, status, auth.actorId, reason, auth.projectKey);
    if (!updated) {
      return { success: false, message: `Package release not found: ${lotText}` };
    }

    let commented: boolean | undefined;
    if (auth.issueKey) {
      commented = await postClearanceComment(
        auth.issueKey,
        `[RecallTwin] Package release ${updated.lotCode} updated to ${updated.status} by ${auth.actorId}. Reason: ${reason}`,
      );
    }
    const twgSync = await syncLotsToTeamworkGraph([updated], undefined, auth.projectKey);
    const commentNote = commented === false ? ' (Jira comment skipped)' : '';
    return {
      success: true,
      message: `Release ${updated.lotCode} is now ${updated.status}${commentNote}. ${twgSync.message}`,
      data: { lot: updated, twgSync, ...(commented !== undefined ? { commented } : {}) },
    };
  } catch (err) {
    return handleActionError(err);
  }
}

export async function publishCapaDossierAction(
  payload: ActionPayload,
  runtimeContext?: ForgeRovoRuntimeContext,
): Promise<ActionResult> {
  try {
    const auth = await authorizeRovoMutationContext(payload, 'publishCapaDossierAction', runtimeContext);
    const rawLot = readInputString(payload, 'lotId');
    const lotInput = typeof rawLot === 'string' ? rawLot.trim() : rawLot;
    const lotText = assertSafeId(assertNonEmptyText(lotInput, 'lotId', 64), 'lotId');
    const rawSpace = readInputString(payload, 'spaceKey');
    if (rawSpace !== undefined && typeof rawSpace !== 'string') {
      throw new ValidationError('spaceKey must be a string');
    }
    let spaceKey: string | undefined;
    if (typeof rawSpace === 'string' && rawSpace.trim().length > 0) {
      const cleaned = rawSpace.trim().replace(/[^A-Za-z0-9_~-]/g, '').slice(0, 32);
      if (!cleaned) {
        throw new ValidationError('Invalid Confluence spaceKey');
      }
      spaceKey = cleaned;
    }

    const resolvedId = (await resolveNodeIdByQuery(lotText, auth.projectKey)) ?? lotText;
    const dataset = await loadGraphDataset(resolvedId, auth.projectKey);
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
        actorAccountId: auth.actorId,
        pageId: result.page.id,
        pageTitle: result.page.title,
        pageUrl: result.page.url,
        sourceNote: 'via Rovo',
        linkedJiraKeys: blast.affectedArtifacts.filter((a) => a.kind === 'JIRA_ISSUE').map((a) => a.externalKey),
        projectKey: auth.projectKey,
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
