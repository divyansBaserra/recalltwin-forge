import Resolver, { Request } from '@forge/resolver';
import { computeBlastRadius, matchLotMentionInText, simulateMitigation } from '../domain/blastRadius';
import { computePrecisionRecallTelemetry } from '../domain/reliabilityEngine';
import {
  assertJiraIssueKey,
  assertLotStatus,
  assertNonEmptyText,
  assertSafeId,
  clampPositiveInt,
  ValidationError,
} from '../domain/validation';
import {
  listAuditEventsPage,
  loadGraphDataset,
  recordAuditEvent,
  resolveNodeIdByQuery,
  updateLotStatus,
} from '../storage/repository';
import {
  assignJiraIssue,
  checkUserJiraPermission,
  fetchJiraIssueSummary,
  inspectJiraWorkflowReadiness,
  postClearanceComment,
  publishConfluenceDossier,
  scanProjectJiraIssues,
} from '../services/atlassianSync';
import { seedRecallScenario } from '../services/demoSeeder';
import {
  createCustomLotAndLineage,
  CreateLotInput,
  linkJiraIssueToLot,
  recordPublishedDossierArtifact,
  spawnEightDActionPlan,
} from '../services/lotService';
import { fetchTeamworkContext, syncLotsToTeamworkGraph } from '../services/twgService';
import { getSbomWebhookConfig } from './webhookIngest';
import {
  checkLotClearanceAction,
  recommendUnloadedSmeAction,
  simulateQuarantineAction,
  traceLotBlastRadiusAction,
} from './rovoActions';

const resolver = new Resolver();

function extractContextIds(req: { context?: Record<string, unknown> }): {
  accountId: string;
  cloudId: string;
  projectKey?: string;
  issueKey?: string;
} {
  const ctx = req.context ?? {};
  const ext = (typeof ctx.extension === 'object' && ctx.extension !== null ? ctx.extension : {}) as {
    project?: { key?: unknown };
    issue?: { key?: unknown };
  };
  return {
    accountId: typeof ctx.accountId === 'string' && ctx.accountId.trim() ? ctx.accountId.trim() : 'unknown-user',
    cloudId: typeof ctx.cloudId === 'string' ? ctx.cloudId : '',
    projectKey: typeof ext.project?.key === 'string' ? ext.project.key : undefined,
    issueKey: typeof ext.issue?.key === 'string' ? ext.issue.key : undefined,
  };
}

function requireUiActor(accountId: string, actionName: string): string {
  if (!accountId || accountId === 'unknown-user') {
    throw new ValidationError(`Authenticated user is required for ${actionName}`);
  }
  return accountId;
}

async function requireJiraEditAccess(projectKey: string | undefined, actionName: string): Promise<void> {
  const canEdit = await checkUserJiraPermission('EDIT_ISSUES', projectKey);
  if (!canEdit) {
    throw new ValidationError(`Jira EDIT_ISSUES permission is required for ${actionName}`);
  }
}

function resolveInDataset(
  query: string,
  dataset: { lots: Array<{ id: string; lotCode: string }>; artifacts: Array<{ id: string; externalKey: string }> },
): string | null {
  const lower = query.trim().toLowerCase();
  if (!lower) return null;
  const lotMatch = dataset.lots.find((l) => l.id.toLowerCase() === lower || l.lotCode.toLowerCase() === lower);
  if (lotMatch) return lotMatch.id;
  const artMatch = dataset.artifacts.find(
    (a) => a.id.toLowerCase() === lower || a.externalKey.toLowerCase() === lower,
  );
  return artMatch ? artMatch.id : null;
}

resolver.define('getDashboardState', async (req: Request<Record<string, unknown>>) => {
  const { accountId, cloudId, projectKey, issueKey } = extractContextIds(req);
  requireUiActor(accountId, 'getDashboardState');
  const payload = (req.payload ?? {}) as { selectedRootId?: string; maxHops?: number };
  const initialDataset = await loadGraphDataset('lot-402', projectKey);

  const issueResolvedId = issueKey
    ? resolveInDataset(issueKey, initialDataset) ?? (await resolveNodeIdByQuery(issueKey, projectKey))
    : null;
  const linkedLotEdge = issueResolvedId
    ? initialDataset.edges.find(
        (e) =>
          e.targetId === issueResolvedId &&
          e.relation === 'TRACKED_IN_JIRA' &&
          initialDataset.lots.some((l) => l.id === e.sourceId),
      )
    : undefined;

  let suggestedLotId: string | undefined;
  let suggestedLotCode: string | undefined;
  if (issueKey && !issueResolvedId && initialDataset.lots.length > 0) {
    try {
      const summaryRow = await fetchJiraIssueSummary(issueKey);
      const matchedLot = summaryRow ? matchLotMentionInText(summaryRow.summary, initialDataset.lots) : null;
      if (matchedLot) {
        suggestedLotId = matchedLot.id;
        suggestedLotCode = matchedLot.lotCode;
      }
    } catch {
      // Non-fatal: manual lot selection remains available in the issue panel.
    }
  }
  let rootId: string | null = null;
  if (payload.selectedRootId) {
    rootId =
      resolveInDataset(payload.selectedRootId, initialDataset) ??
      (await resolveNodeIdByQuery(payload.selectedRootId, projectKey));
  } else if (linkedLotEdge?.sourceId) {
    rootId = linkedLotEdge.sourceId;
  } else if (issueResolvedId) {
    rootId = issueResolvedId;
  } else if (suggestedLotId) {
    rootId = suggestedLotId;
  }
  if (!rootId && initialDataset.lots[0]?.id) {
    rootId = initialDataset.lots[0].id;
  }

  let blast = null;
  if (rootId) {
    try {
      blast = computeBlastRadius({
        ...initialDataset,
        rootId,
        maxHops: clampPositiveInt(payload.maxHops, 4, 6),
      });
    } catch {
      blast = null;
    }
  }
  const linkedLotId = linkedLotEdge?.sourceId ?? blast?.affectedLots[0]?.id;
  const [auditPage, twg, workflowMeta] = await Promise.all([
    listAuditEventsPage(25, 0, projectKey),
    fetchTeamworkContext(accountId, cloudId, projectKey),
    inspectJiraWorkflowReadiness(projectKey),
  ]);

  const gateVerifiedByTrigger = auditPage.events.some(
    (e) => e.action_type === 'WORKFLOW_GATE_PASSED' || e.action_type === 'WORKFLOW_GATE_BLOCKED',
  );

  return {
    projectKey,
    issueKey,
    issueLinked: Boolean(issueResolvedId),
    linkedLotId,
    suggestedLotId,
    suggestedLotCode,
    dataset: initialDataset,
    blast,
    auditEvents: auditPage.events,
    auditTotalCount: auditPage.totalCount,
    auditHasMore: auditPage.hasMore,
    workflowGateStatus: {
      validatorKey: 'recalltwin-release-gate',
      projectAccessible: workflowMeta.projectAccessible,
      statusCount: workflowMeta.statusCount,
      verifiedRuntimeCheck: gateVerifiedByTrigger,
    },
    twg,
  };
});

resolver.define('runSimulation', async (req: Request<Record<string, unknown>>) => {
  const { accountId, projectKey } = extractContextIds(req);
  requireUiActor(accountId, 'runSimulation');
  const payload = (req.payload ?? {}) as {
    rootId?: string;
    targetLotId?: string;
    scenario?: 'QUARANTINE_NOW' | 'DELAYED_RECALL' | 'REROUTE_BACKUP';
  };
  const rootId = assertSafeId(payload.rootId ?? 'lot-402', 'rootId');
  const targetLotId = assertSafeId(payload.targetLotId ?? rootId, 'targetLotId');
  const scenario = payload.scenario ?? 'REROUTE_BACKUP';
  const dataset = await loadGraphDataset(rootId, projectKey);
  const baseline = computeBlastRadius(dataset);
  return simulateMitigation(baseline, dataset.lots, dataset.suppliers, { scenario, targetLotId });
});

resolver.define('updateLotStatusAction', async (req: Request<Record<string, unknown>>) => {
  const { accountId, projectKey, issueKey } = extractContextIds(req);
  const actorId = requireUiActor(accountId, 'updateLotStatusAction');
  await requireJiraEditAccess(projectKey, 'updateLotStatusAction');
  const payload = (req.payload ?? {}) as {
    lotId?: string;
    status?: string;
    reason?: string;
    issueKey?: string;
  };
  const lotId = assertSafeId(payload.lotId, 'lotId');
  const status = assertLotStatus(payload.status);
  const reason = assertNonEmptyText(payload.reason ?? 'Updated via RecallTwin Command Center', 'reason', 400);
  const updated = await updateLotStatus(lotId, status, actorId, reason, projectKey);
  if (!updated) {
    throw new Error(`Package release not found: ${lotId}`);
  }
  const targetKey = payload.issueKey
    ? assertJiraIssueKey(payload.issueKey.trim().toUpperCase())
    : issueKey;
  if (targetKey) {
    await postClearanceComment(
      targetKey,
      `[RecallTwin] Release ${updated.lotCode} gate status changed to ${updated.status}. Reason: ${reason}`,
    );
  }
  const sync = await syncLotsToTeamworkGraph([updated]);
  return { lot: updated, sync };
});

resolver.define('publishDossierAction', async (req: Request<Record<string, unknown>>) => {
  const { accountId, projectKey } = extractContextIds(req);
  const actorId = requireUiActor(accountId, 'publishDossierAction');
  const payload = (req.payload ?? {}) as { lotId?: string; spaceKey?: string };
  const lotId = assertSafeId(payload.lotId ?? 'lot-402', 'lotId');
  const spaceKey =
    typeof payload.spaceKey === 'string' && payload.spaceKey.trim()
      ? payload.spaceKey.trim().replace(/[^A-Za-z0-9_~-]/g, '').slice(0, 32)
      : undefined;
  const dataset = await loadGraphDataset(lotId, projectKey);
  const lot = dataset.lots.find((l) => l.id === lotId);
  if (!lot) {
    throw new Error(`Package release not found: ${lotId}`);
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
      linkedJiraKeys: blast.affectedArtifacts.filter((a) => a.kind === 'JIRA_ISSUE').map((a) => a.externalKey),
      projectKey,
    });
  }
  return result;
});

resolver.define('seedDemoWorkspace', async (req: Request<Record<string, unknown>>) => {
  const { accountId, projectKey, issueKey } = extractContextIds(req);
  const actorId = requireUiActor(accountId, 'seedDemoWorkspace');
  const payload = (req.payload ?? {}) as { projectKey?: string };
  const targetProject = payload.projectKey ?? projectKey;
  await requireJiraEditAccess(targetProject, 'seedDemoWorkspace');
  return seedRecallScenario({
    actorAccountId: actorId,
    projectKey: targetProject,
    issueKey,
  });
});

resolver.define('syncTwgConnector', async (req: Request<Record<string, unknown>>) => {
  const { accountId, projectKey } = extractContextIds(req);
  requireUiActor(accountId, 'syncTwgConnector');
  const dataset = await loadGraphDataset('lot-402', projectKey);
  return syncLotsToTeamworkGraph(dataset.lots, dataset);
});

resolver.define('createLotAction', async (req: Request<Record<string, unknown>>) => {
  const { accountId, projectKey } = extractContextIds(req);
  const actorId = requireUiActor(accountId, 'createLotAction');
  const payload = (req.payload ?? {}) as Omit<CreateLotInput, 'actorAccountId'>;
  return createCustomLotAndLineage({
    ...payload,
    projectKey: payload.projectKey ?? projectKey,
    actorAccountId: actorId,
  });
});

resolver.define('linkIssueToLotAction', async (req: Request<Record<string, unknown>>) => {
  const { accountId, projectKey, issueKey: ctxIssueKey } = extractContextIds(req);
  const actorId = requireUiActor(accountId, 'linkIssueToLotAction');
  const payload = (req.payload ?? {}) as { lotId?: string; issueKey?: string };
  return linkJiraIssueToLot({
    actorAccountId: actorId,
    lotId: payload.lotId ?? '',
    issueKey: payload.issueKey ?? ctxIssueKey ?? '',
    projectKey,
  });
});

resolver.define('assignSmeToIssueAction', async (req: Request<Record<string, unknown>>) => {
  const { accountId, projectKey, issueKey: ctxIssueKey } = extractContextIds(req);
  const actorId = requireUiActor(accountId, 'assignSmeToIssueAction');
  const payload = (req.payload ?? {}) as {
    lotId?: string;
    issueKey?: string;
    assigneeAccountId?: string;
    assigneeName?: string;
    rationale?: string;
  };
  const safeLotId = assertSafeId(payload.lotId ?? 'lot-402', 'lotId');
  const safeIssueKey = assertJiraIssueKey((payload.issueKey ?? ctxIssueKey ?? '').trim().toUpperCase());
  const safeAssigneeId = assertNonEmptyText(payload.assigneeAccountId, 'assigneeAccountId', 128);
  const safeAssigneeName = assertNonEmptyText(payload.assigneeName ?? safeAssigneeId, 'assigneeName', 120);
  const safeRationale = assertNonEmptyText(
    payload.rationale ?? 'Workload-verified via Teamwork Graph',
    'rationale',
    240,
  );

  const ok = await assignJiraIssue(safeIssueKey, safeAssigneeId);
  if (!ok) {
    throw new ValidationError(`Unable to assign ${safeIssueKey}; check Jira Assign Issues permission.`);
  }
  await postClearanceComment(
    safeIssueKey,
    `[RecallTwin] Incident Lead assigned to ${safeAssigneeName} (${safeRationale}).`,
  );
  await recordAuditEvent(
    safeLotId,
    actorId,
    'SME_ASSIGNED',
    `Assigned ${safeAssigneeName} to ${safeIssueKey} (${safeRationale})`,
    projectKey,
  );
  return { assigned: true, issueKey: safeIssueKey, assigneeName: safeAssigneeName };
});

resolver.define('scanProjectIssuesAction', async (req: Request<Record<string, unknown>>) => {
  const { accountId, projectKey } = extractContextIds(req);
  requireUiActor(accountId, 'scanProjectIssuesAction');
  const payload = (req.payload ?? {}) as { projectKey?: string };
  const targetProject = payload.projectKey ?? projectKey ?? '';
  if (!targetProject) {
    throw new ValidationError('projectKey is required to scan Jira issues');
  }
  const dataset = await loadGraphDataset('lot-402', targetProject);
  const issues = await scanProjectJiraIssues(targetProject, dataset.lots);
  return { projectKey: targetProject, issues };
});

resolver.define('spawnEightDPlanAction', async (req: Request<Record<string, unknown>>) => {
  const { accountId, projectKey } = extractContextIds(req);
  const actorId = requireUiActor(accountId, 'spawnEightDPlanAction');
  const payload = (req.payload ?? {}) as { lotId?: string; projectKey?: string; assigneeAccountId?: string };
  const targetProject = payload.projectKey ?? projectKey ?? '';
  if (!targetProject) {
    throw new ValidationError('projectKey is required to spawn 8D Jira tasks');
  }
  return spawnEightDActionPlan({
    actorAccountId: actorId,
    projectKey: targetProject,
    lotId: payload.lotId ?? 'lot-402',
    assigneeAccountId: payload.assigneeAccountId,
  });
});

resolver.define('runMcpToolPreview', async (req: Request<Record<string, unknown>>) => {
  const { accountId, cloudId, projectKey, issueKey } = extractContextIds(req);
  const actorId = requireUiActor(accountId, 'runMcpToolPreview');
  const payload = (req.payload ?? {}) as { toolKey?: string; input?: Record<string, unknown> };
  const actionCtx = {
    input: payload.input ?? {},
    context: {
      cloudId,
      extension: { projectKey, issueKey },
      principal: { accountId: actorId },
    },
  };
  switch (payload.toolKey) {
    case 'trace-lot-blast-radius':
      return traceLotBlastRadiusAction(actionCtx);
    case 'simulate-quarantine-hold':
      return simulateQuarantineAction(actionCtx);
    case 'check-lot-clearance':
      return checkLotClearanceAction(actionCtx);
    case 'recommend-unloaded-sme':
      return recommendUnloadedSmeAction(actionCtx);
    default:
      throw new ValidationError('Unsupported MCP tool key');
  }
});

resolver.define('cascadeHoldLotsAction', async (req: Request<Record<string, unknown>>) => {
  const { accountId, projectKey } = extractContextIds(req);
  const actorId = requireUiActor(accountId, 'cascadeHoldLotsAction');
  await requireJiraEditAccess(projectKey, 'cascadeHoldLotsAction');
  const payload = (req.payload ?? {}) as { lotIds?: unknown; reason?: string };
  const rawList = Array.isArray(payload.lotIds) ? payload.lotIds : [];
  if (rawList.length === 0) {
    throw new ValidationError('At least one lotId is required for cascade hold');
  }
  const safeReason = assertNonEmptyText(
    payload.reason ?? 'Cascade release hold across correlated sibling packages',
    'reason',
    400,
  );
  const boundedIds = Array.from(
    new Set(rawList.slice(0, 10).map((item) => assertSafeId(typeof item === 'string' ? item : '', 'lotId'))),
  );

  const updatedLots = [];
  for (const id of boundedIds) {
    const updated = await updateLotStatus(id, 'QUARANTINED', actorId, safeReason, projectKey);
    if (updated) {
      updatedLots.push(updated);
    }
  }
  const sync = updatedLots.length > 0 ? await syncLotsToTeamworkGraph(updatedLots) : null;
  return {
    quarantinedCount: updatedLots.length,
    lotCodes: updatedLots.map((l) => l.lotCode),
    sync,
  };
});

resolver.define('listAuditEventsAction', async (req: Request<Record<string, unknown>>) => {
  const { accountId, projectKey } = extractContextIds(req);
  requireUiActor(accountId, 'listAuditEventsAction');
  const payload = (req.payload ?? {}) as { limit?: number; offset?: number };
  const limit = clampPositiveInt(payload.limit, 25, 50);
  const offset = typeof payload.offset === 'number' && Number.isFinite(payload.offset)
    ? Math.max(0, Math.min(Math.floor(payload.offset), 5000))
    : 0;
  return listAuditEventsPage(limit, offset, projectKey);
});

resolver.define('getSbomWebhookAction', async (req: Request<Record<string, unknown>>) => {
  const { accountId, projectKey } = extractContextIds(req);
  requireUiActor(accountId, 'getSbomWebhookAction');
  const payload = (req.payload ?? {}) as { reveal?: boolean; rotate?: boolean };
  if (payload.reveal || payload.rotate) {
    await requireJiraEditAccess(projectKey, 'getSbomWebhookAction');
  }
  return getSbomWebhookConfig(Boolean(payload.reveal || payload.rotate), Boolean(payload.rotate));
});

export const uiResolverHandler = resolver.getDefinitions();
