import Resolver, { Request } from '@forge/resolver';
import { computeBlastRadius, matchLotMentionInText, simulateMitigation } from '../domain/blastRadius';
import { computePrecisionRecallTelemetry } from '../domain/reliabilityEngine';
import { ApplicabilityStatus, FixProvenance } from '../domain/types';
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
  listProjectAdvisories,
  listProjectEdgeEvidence,
  listProjectFindingObservations,
  listProjectPackageFindings,
  listProjectPackageIdentities,
  listProjectSbomComponents,
  listProjectSbomDocuments,
  loadGraphDataset,
  recordAuditEvent,
  resolveNodeIdByQuery,
  updateLotStatus,
  updateManualFindingTriage,
} from '../storage/repository';
import {
  assignJiraIssue,
  fetchJiraIssueSummary,
  inspectJiraWorkflowReadiness,
  postClearanceComment,
  publishConfluenceDossier,
  scanProjectJiraIssues,
} from '../services/atlassianSync';
import {
  JiraPermissionKey,
  requireJiraProjectPermission,
  resolveVerifiedUiProjectKey,
  verifyJiraIssueTarget,
} from '../services/jiraAuth';
import { seedRecallScenario } from '../services/demoSeeder';
import {
  createCustomLotAndLineage,
  CreateLotInput,
  linkJiraIssueToLot,
  recordPublishedDossierArtifact,
  spawnEightDActionPlan,
} from '../services/lotService';
import { fetchTeamworkContext, syncLotsToTeamworkGraph } from '../services/twgService';
import {
  ingestCycloneDxSbom,
  MAX_SBOM_RAW_BODY_BYTES,
  PartialSbomIngestionError,
} from '../services/sbomIngestService';
import {
  readVulnerabilityGatePolicySafe,
  setVulnerabilityGatePolicy,
} from '../services/vulnPolicyService';
import { getSbomWebhookConfig, peekSbomWebhookConfig } from './webhookIngest';
import { evaluateIssueReleaseGatePreview } from './jiraGovernance';
import {
  checkLotClearanceAction,
  recommendUnloadedSmeAction,
  simulateQuarantineAction,
  traceLotBlastRadiusAction,
} from './rovoActions';
import {
  assertDiagnosticConfirmToken,
  assertStrictAdminContextProjectKey,
  runWave75ReadOnlyDiagnostics,
} from '../services/wave75Diagnostics';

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

function optionalStringField(value: unknown, fieldName: string): string | undefined {
  if (value === undefined) {
    return undefined;
  }
  if (typeof value !== 'string') {
    throw new ValidationError(`${fieldName} must be a string`);
  }
  return value;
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

function resolveLotIdFromDataset(
  requestedId: unknown,
  dataset: { lots: Array<{ id: string; lotCode: string }> },
): string | null {
  if (typeof requestedId === 'string' && requestedId.trim().length > 0) {
    const trimmed = assertSafeId(requestedId.trim(), 'lotId');
    const match = dataset.lots.find(
      (l) => l.id === trimmed || l.lotCode.toLowerCase() === trimmed.toLowerCase(),
    );
    return match ? match.id : null;
  }
  return dataset.lots[0]?.id ?? null;
}

resolver.define('getDashboardState', async (req: Request<Record<string, unknown>>) => {
  const { accountId, cloudId, projectKey, issueKey } = extractContextIds(req);
  const actorId = requireUiActor(accountId, 'getDashboardState');
  const payload = (req.payload ?? {}) as { projectKey?: unknown; selectedRootId?: string; maxHops?: number };
  const clientProject = optionalStringField(payload.projectKey, 'projectKey');
  const verifiedProject = resolveVerifiedUiProjectKey(projectKey, clientProject, 'getDashboardState');
  await requireJiraProjectPermission(verifiedProject, ['BROWSE_PROJECTS'], 'getDashboardState');
  const selectedRoot = optionalStringField(payload.selectedRootId, 'selectedRootId');
  const initialDataset = await loadGraphDataset('default-root', verifiedProject);

  const issueResolvedId = issueKey
    ? resolveInDataset(issueKey, initialDataset) ?? (await resolveNodeIdByQuery(issueKey, verifiedProject))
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
  let verifiedIssueSummary: string | undefined;
  if (issueKey && !issueResolvedId && initialDataset.lots.length > 0) {
    try {
      const summaryRow = await fetchJiraIssueSummary(issueKey);
      const validSummaryProject =
        typeof summaryRow?.projectKey === 'string' &&
        summaryRow.projectKey !== 'GLOBAL' &&
        /^[A-Z][A-Z0-9_]{0,19}$/.test(summaryRow.projectKey) &&
        summaryRow.projectKey === verifiedProject;
      if (summaryRow && !validSummaryProject) {
        console.warn('[RecallTwin] Ignored Jira summary from mismatched or unverified project context', {
          issueKey,
          verifiedProject,
        });
      }
      if (summaryRow && validSummaryProject && typeof summaryRow.summary === 'string') {
        verifiedIssueSummary = summaryRow.summary;
      }
      const matchedLot =
        summaryRow && validSummaryProject
          ? matchLotMentionInText(summaryRow.summary, initialDataset.lots)
          : null;
      if (matchedLot) {
        suggestedLotId = matchedLot.id;
        suggestedLotCode = matchedLot.lotCode;
      }
    } catch {
      // Non-fatal: manual lot selection remains available in the issue panel.
    }
  }
  let rootId: string | null = null;
  if (selectedRoot) {
    rootId =
      resolveInDataset(selectedRoot, initialDataset) ??
      (await resolveNodeIdByQuery(selectedRoot, verifiedProject));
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
  const [auditPage, twg, workflowMeta, packageIdentities, sbomDocuments, advisories, safePolicyRead] =
    await Promise.all([
      listAuditEventsPage(25, 0, verifiedProject),
      fetchTeamworkContext(actorId, cloudId, verifiedProject, { includeProjectSyncStatus: true }),
      inspectJiraWorkflowReadiness(verifiedProject),
      listProjectPackageIdentities(verifiedProject, 500),
      listProjectSbomDocuments(verifiedProject, 25),
      listProjectAdvisories(verifiedProject, 200),
      readVulnerabilityGatePolicySafe(verifiedProject),
    ]);
  const [sbomComponents, edgeEvidence] =
    sbomDocuments.length > 0
      ? await Promise.all([
          listProjectSbomComponents(verifiedProject, 500),
          listProjectEdgeEvidence(verifiedProject, 500),
        ])
      : [[], []];
  const [packageFindings, findingObservations] =
    advisories.length > 0
      ? await Promise.all([
          listProjectPackageFindings(verifiedProject, 200),
          listProjectFindingObservations(verifiedProject, 300),
        ])
      : [[], []];

  const gateVerifiedByTrigger = auditPage.events.some(
    (e) => e.action_type === 'WORKFLOW_GATE_PASSED' || e.action_type === 'WORKFLOW_GATE_BLOCKED',
  );

  const releaseGateEvaluation =
    issueKey && verifiedProject !== 'GLOBAL' && initialDataset.lots.length > 0
      ? await evaluateIssueReleaseGatePreview({
          projectKey: verifiedProject,
          issueKey,
          dataset: initialDataset,
          summary: verifiedIssueSummary,
          safePolicyRead,
        })
      : undefined;

  return {
    projectKey: verifiedProject,
    issueKey,
    issueLinked: Boolean(issueResolvedId),
    linkedLotId,
    suggestedLotId,
    suggestedLotCode,
    dataset: initialDataset,
    packageIdentities,
    sbomDocuments,
    sbomComponents,
    edgeEvidence,
    advisories,
    packageFindings,
    findingObservations,
    vulnerabilityPolicy: safePolicyRead.policy,
    ...(safePolicyRead.policyCorrupt
      ? {
          vulnerabilityPolicyCorrupt: true,
          vulnerabilityPolicyError: safePolicyRead.policyError,
        }
      : {}),
    ...(releaseGateEvaluation ? { releaseGateEvaluation } : {}),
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
    projectKey?: string;
  };
  const verifiedProject = resolveVerifiedUiProjectKey(
    projectKey,
    optionalStringField(payload.projectKey, 'projectKey'),
    'runSimulation',
  );
  await requireJiraProjectPermission(verifiedProject, ['BROWSE_PROJECTS'], 'runSimulation');
  const scenario = payload.scenario ?? 'REROUTE_BACKUP';
  const dataset = await loadGraphDataset('default-root', verifiedProject);
  const targetLotId = resolveLotIdFromDataset(payload.targetLotId ?? payload.rootId, dataset);
  if (!targetLotId) {
    throw new ValidationError('Package release not found in current project');
  }
  const baseline = computeBlastRadius({ ...dataset, rootId: targetLotId });
  return simulateMitigation(baseline, dataset.lots, dataset.suppliers, { scenario, targetLotId });
});

resolver.define('updateLotStatusAction', async (req: Request<Record<string, unknown>>) => {
  const { accountId, projectKey, issueKey } = extractContextIds(req);
  const actorId = requireUiActor(accountId, 'updateLotStatusAction');
  const verifiedProject = resolveVerifiedUiProjectKey(projectKey, undefined, 'updateLotStatusAction');
  const payload = (req.payload ?? {}) as {
    lotId?: string;
    status?: string;
    reason?: string;
    issueKey?: string;
  };
  const lotId = assertSafeId(payload.lotId, 'lotId');
  const status = assertLotStatus(payload.status);
  const reason = assertNonEmptyText(payload.reason ?? 'Updated via RecallTwin Command Center', 'reason', 400);
  const clientIssueRaw = optionalStringField(payload.issueKey, 'issueKey');
  const clientIssue = clientIssueRaw && clientIssueRaw.trim().length > 0
    ? assertJiraIssueKey(clientIssueRaw.trim().toUpperCase())
    : undefined;
  const ctxIssue = issueKey && issueKey.trim().length > 0
    ? assertJiraIssueKey(issueKey.trim().toUpperCase())
    : undefined;
  if (ctxIssue && clientIssue && ctxIssue !== clientIssue) {
    throw new ValidationError(`issueKey ${clientIssue} does not match active Jira issue ${ctxIssue}`);
  }
  const targetKey = clientIssue ?? ctxIssue;
  await requireJiraProjectPermission(verifiedProject, ['EDIT_ISSUES'], 'updateLotStatusAction', targetKey);
  if (targetKey) {
    await verifyJiraIssueTarget(targetKey, verifiedProject);
  }
  const updated = await updateLotStatus(lotId, status, actorId, reason, verifiedProject);
  if (!updated) {
    throw new Error(`Package release not found: ${lotId}`);
  }
  let commented: boolean | undefined;
  if (targetKey) {
    commented = await postClearanceComment(
      targetKey,
      `[RecallTwin] Release ${updated.lotCode} gate status changed to ${updated.status}. Reason: ${reason}`,
    );
  }
  const sync = await syncLotsToTeamworkGraph([updated], undefined, verifiedProject);
  return { lot: updated, sync, ...(commented !== undefined ? { commented } : {}) };
});

resolver.define('publishDossierAction', async (req: Request<Record<string, unknown>>) => {
  const { accountId, projectKey } = extractContextIds(req);
  const actorId = requireUiActor(accountId, 'publishDossierAction');
  const verifiedProject = resolveVerifiedUiProjectKey(projectKey, undefined, 'publishDossierAction');
  await requireJiraProjectPermission(verifiedProject, ['EDIT_ISSUES'], 'publishDossierAction');
  const payload = (req.payload ?? {}) as { lotId?: unknown; spaceKey?: unknown };
  const requestedLotId = optionalStringField(payload.lotId, 'lotId');
  const rawSpace = optionalStringField(payload.spaceKey, 'spaceKey');
  let spaceKey: string | undefined;
  if (rawSpace !== undefined && rawSpace.trim().length > 0) {
    const cleaned = rawSpace.trim().replace(/[^A-Za-z0-9_~-]/g, '').slice(0, 32);
    if (!cleaned) {
      throw new ValidationError('Invalid Confluence spaceKey');
    }
    spaceKey = cleaned;
  }
  const dataset = await loadGraphDataset('default-root', verifiedProject);
  const lotId = resolveLotIdFromDataset(requestedLotId, dataset);
  const lot = lotId ? dataset.lots.find((l) => l.id === lotId) : undefined;
  if (!lot || !lotId) {
    throw new Error('Package release not found in current project');
  }
  const blast = computeBlastRadius({ ...dataset, rootId: lotId });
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
      projectKey: verifiedProject,
    });
  }
  return result;
});

resolver.define('seedDemoWorkspace', async (req: Request<Record<string, unknown>>) => {
  const { accountId, projectKey, issueKey } = extractContextIds(req);
  const actorId = requireUiActor(accountId, 'seedDemoWorkspace');
  const payload = (req.payload ?? {}) as {
    projectKey?: string;
    confirmReset?: boolean;
    confirmProjectKey?: string;
  };
  const verifiedProject = resolveVerifiedUiProjectKey(projectKey, payload.projectKey, 'seedDemoWorkspace');
  await requireJiraProjectPermission(verifiedProject, ['EDIT_ISSUES'], 'seedDemoWorkspace');
  return seedRecallScenario({
    actorAccountId: actorId,
    projectKey: verifiedProject,
    issueKey,
    confirmReset: payload.confirmReset === true,
    confirmProjectKey: typeof payload.confirmProjectKey === 'string' ? payload.confirmProjectKey : undefined,
  });
});

resolver.define('syncTwgConnector', async (req: Request<Record<string, unknown>>) => {
  const { accountId, projectKey } = extractContextIds(req);
  requireUiActor(accountId, 'syncTwgConnector');
  const verifiedProject = resolveVerifiedUiProjectKey(projectKey, undefined, 'syncTwgConnector');
  await requireJiraProjectPermission(verifiedProject, ['EDIT_ISSUES'], 'syncTwgConnector');
  const dataset = await loadGraphDataset('default-root', verifiedProject);
  return syncLotsToTeamworkGraph(dataset.lots, dataset, verifiedProject);
});

resolver.define('createLotAction', async (req: Request<Record<string, unknown>>) => {
  const { accountId, projectKey } = extractContextIds(req);
  const actorId = requireUiActor(accountId, 'createLotAction');
  const payload = (req.payload ?? {}) as Omit<CreateLotInput, 'actorAccountId'>;
  const verifiedProject = resolveVerifiedUiProjectKey(projectKey, payload.projectKey, 'createLotAction');
  const requiredPerms: JiraPermissionKey[] = payload.autoCreateCapa
    ? ['EDIT_ISSUES', 'CREATE_ISSUES']
    : ['EDIT_ISSUES'];
  const optionalIssue =
    typeof payload.issueKey === 'string' && payload.issueKey.trim().length > 0
      ? assertJiraIssueKey(payload.issueKey.trim().toUpperCase())
      : undefined;
  const optionalPurl = optionalStringField(payload.purl, 'purl');
  await requireJiraProjectPermission(verifiedProject, requiredPerms, 'createLotAction', optionalIssue);
  return createCustomLotAndLineage({
    ...payload,
    purl: optionalPurl,
    projectKey: verifiedProject,
    actorAccountId: actorId,
  });
});

resolver.define('linkIssueToLotAction', async (req: Request<Record<string, unknown>>) => {
  const { accountId, projectKey, issueKey: ctxIssueKey } = extractContextIds(req);
  const actorId = requireUiActor(accountId, 'linkIssueToLotAction');
  const verifiedProject = resolveVerifiedUiProjectKey(projectKey, undefined, 'linkIssueToLotAction');
  const payload = (req.payload ?? {}) as { lotId?: unknown; issueKey?: unknown };
  const payloadLotId = optionalStringField(payload.lotId, 'lotId');
  const payloadIssue = optionalStringField(payload.issueKey, 'issueKey');
  const targetIssueKey = assertJiraIssueKey((payloadIssue ?? ctxIssueKey ?? '').trim().toUpperCase());
  await requireJiraProjectPermission(verifiedProject, ['EDIT_ISSUES'], 'linkIssueToLotAction', targetIssueKey);
  return linkJiraIssueToLot({
    actorAccountId: actorId,
    lotId: payloadLotId ?? '',
    issueKey: targetIssueKey,
    projectKey: verifiedProject,
  });
});

resolver.define('assignSmeToIssueAction', async (req: Request<Record<string, unknown>>) => {
  const { accountId, projectKey, issueKey: ctxIssueKey } = extractContextIds(req);
  const actorId = requireUiActor(accountId, 'assignSmeToIssueAction');
  const verifiedProject = resolveVerifiedUiProjectKey(projectKey, undefined, 'assignSmeToIssueAction');
  const payload = (req.payload ?? {}) as {
    lotId?: unknown;
    issueKey?: unknown;
    assigneeAccountId?: unknown;
    assigneeName?: unknown;
    rationale?: unknown;
  };
  const payloadIssue = optionalStringField(payload.issueKey, 'issueKey');
  const payloadLotId = optionalStringField(payload.lotId, 'lotId');
  const safeIssueKey = assertJiraIssueKey((payloadIssue ?? ctxIssueKey ?? '').trim().toUpperCase());
  const safeAssigneeId = assertNonEmptyText(payload.assigneeAccountId, 'assigneeAccountId', 128);
  const safeAssigneeName = assertNonEmptyText(payload.assigneeName ?? safeAssigneeId, 'assigneeName', 120);
  const safeRationale = assertNonEmptyText(
    payload.rationale ?? 'Workload-verified via Teamwork Graph',
    'rationale',
    240,
  );
  await requireJiraProjectPermission(
    verifiedProject,
    ['EDIT_ISSUES', 'ASSIGN_ISSUES'],
    'assignSmeToIssueAction',
    safeIssueKey,
  );
  await verifyJiraIssueTarget(safeIssueKey, verifiedProject);

  const dataset = await loadGraphDataset('default-root', verifiedProject);
  let safeLotId: string;
  if (payloadLotId !== undefined && payloadLotId.trim().length > 0) {
    const resolved = resolveLotIdFromDataset(payloadLotId, dataset);
    if (!resolved) {
      throw new ValidationError(`Package release not found: ${payloadLotId}`);
    }
    safeLotId = resolved;
  } else {
    const issueArt = dataset.artifacts.find(
      (a) => a.kind === 'JIRA_ISSUE' && a.externalKey.toUpperCase() === safeIssueKey,
    );
    const linkedEdge = issueArt
      ? dataset.edges.find((e) => e.targetId === issueArt.id && e.relation === 'TRACKED_IN_JIRA')
      : undefined;
    if (!linkedEdge) {
      throw new ValidationError(`lotId is required when assigning owner for unlinked Jira issue ${safeIssueKey}`);
    }
    safeLotId = linkedEdge.sourceId;
  }

  const ok = await assignJiraIssue(safeIssueKey, safeAssigneeId);
  if (!ok) {
    throw new ValidationError(`Unable to assign ${safeIssueKey}; check Jira Assign Issues permission.`);
  }
  const commented = await postClearanceComment(
    safeIssueKey,
    `[RecallTwin] Incident Lead assigned to ${safeAssigneeName} (${safeRationale}).`,
  );
  try {
    await recordAuditEvent(
      safeLotId,
      actorId,
      'SME_ASSIGNED',
      `Assigned ${safeAssigneeName} to ${safeIssueKey} (${safeRationale})`,
      verifiedProject,
    );
  } catch (err) {
    const reason = err instanceof Error ? err.message : 'unexpected persistence error';
    throw new Error(
      `Jira issue ${safeIssueKey} was assigned to ${safeAssigneeName}, but SQL audit logging failed: ${reason}`,
    );
  }
  return { assigned: true, commented, issueKey: safeIssueKey, assigneeName: safeAssigneeName };
});

resolver.define('scanProjectIssuesAction', async (req: Request<Record<string, unknown>>) => {
  const { accountId, projectKey } = extractContextIds(req);
  requireUiActor(accountId, 'scanProjectIssuesAction');
  const payload = (req.payload ?? {}) as { projectKey?: unknown };
  const verifiedProject = resolveVerifiedUiProjectKey(
    projectKey,
    optionalStringField(payload.projectKey, 'projectKey'),
    'scanProjectIssuesAction',
  );
  await requireJiraProjectPermission(verifiedProject, ['BROWSE_PROJECTS'], 'scanProjectIssuesAction');
  const dataset = await loadGraphDataset('default-root', verifiedProject);
  const issues = await scanProjectJiraIssues(verifiedProject, dataset.lots);
  return { projectKey: verifiedProject, issues };
});

resolver.define('spawnEightDPlanAction', async (req: Request<Record<string, unknown>>) => {
  const { accountId, projectKey } = extractContextIds(req);
  const actorId = requireUiActor(accountId, 'spawnEightDPlanAction');
  const payload = (req.payload ?? {}) as { lotId?: string; projectKey?: string; assigneeAccountId?: string };
  const verifiedProject = resolveVerifiedUiProjectKey(projectKey, payload.projectKey, 'spawnEightDPlanAction');
  await requireJiraProjectPermission(verifiedProject, ['EDIT_ISSUES', 'CREATE_ISSUES'], 'spawnEightDPlanAction');
  return spawnEightDActionPlan({
    actorAccountId: actorId,
    projectKey: verifiedProject,
    lotId: payload.lotId,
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
      return recommendUnloadedSmeAction(actionCtx, { principal: { accountId: actorId } });
    default:
      throw new ValidationError('Unsupported MCP tool key');
  }
});

resolver.define('cascadeHoldLotsAction', async (req: Request<Record<string, unknown>>) => {
  const { accountId, projectKey } = extractContextIds(req);
  const actorId = requireUiActor(accountId, 'cascadeHoldLotsAction');
  const verifiedProject = resolveVerifiedUiProjectKey(projectKey, undefined, 'cascadeHoldLotsAction');
  await requireJiraProjectPermission(verifiedProject, ['EDIT_ISSUES'], 'cascadeHoldLotsAction');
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
  if (rawList.length > 50) {
    throw new ValidationError('Bulk hold supports at most 10 package releases per request.');
  }
  const boundedIds = Array.from(
    new Set(rawList.map((item) => assertSafeId(typeof item === 'string' ? item : '', 'lotId'))),
  );
  if (boundedIds.length > 10) {
    throw new ValidationError('Bulk hold supports at most 10 unique package releases per request.');
  }
  const precheckDataset = await loadGraphDataset('default-root', verifiedProject);
  const existingLotIds = new Set(precheckDataset.lots.map((l) => l.id));
  const missingIds = boundedIds.filter((id) => !existingLotIds.has(id));
  if (missingIds.length > 0) {
    throw new ValidationError(
      `No matching package releases found in ${verifiedProject} for cascade hold: ${missingIds.join(', ')}`,
    );
  }

  const updatedLots = [];
  for (const id of boundedIds) {
    try {
      const updated = await updateLotStatus(id, 'QUARANTINED', actorId, safeReason, verifiedProject);
      if (updated) {
        updatedLots.push(updated);
      }
    } catch (err) {
      const reason = err instanceof Error ? err.message : 'unexpected persistence error';
      throw new Error(
        `Partial cascade hold failure at ${id} (already quarantined: ${updatedLots.map((l) => l.lotCode).join(', ') || 'none'}): ${reason}`,
      );
    }
  }
  if (updatedLots.length === 0) {
    throw new ValidationError('No matching package releases found in current project for cascade hold');
  }
  const sync = updatedLots.length > 0 ? await syncLotsToTeamworkGraph(updatedLots, undefined, verifiedProject) : null;
  return {
    quarantinedCount: updatedLots.length,
    lotCodes: updatedLots.map((l) => l.lotCode),
    sync,
  };
});

resolver.define('listAuditEventsAction', async (req: Request<Record<string, unknown>>) => {
  const { accountId, projectKey } = extractContextIds(req);
  requireUiActor(accountId, 'listAuditEventsAction');
  const payload = (req.payload ?? {}) as { limit?: number; offset?: number; projectKey?: string };
  const verifiedProject = resolveVerifiedUiProjectKey(
    projectKey,
    optionalStringField(payload.projectKey, 'projectKey'),
    'listAuditEventsAction',
  );
  await requireJiraProjectPermission(verifiedProject, ['BROWSE_PROJECTS'], 'listAuditEventsAction');
  const limit = clampPositiveInt(payload.limit, 25, 50);
  const offset = typeof payload.offset === 'number' && Number.isFinite(payload.offset)
    ? Math.max(0, Math.min(Math.floor(payload.offset), 5000))
    : 0;
  return listAuditEventsPage(limit, offset, verifiedProject);
});

resolver.define('getSbomWebhookAction', async (req: Request<Record<string, unknown>>) => {
  const { accountId, projectKey } = extractContextIds(req);
  requireUiActor(accountId, 'getSbomWebhookAction');
  const verifiedProject = resolveVerifiedUiProjectKey(projectKey, undefined, 'getSbomWebhookAction');
  const payload = (req.payload ?? {}) as { reveal?: boolean; rotate?: boolean };
  if (payload.reveal || payload.rotate) {
    await requireJiraProjectPermission(verifiedProject, ['EDIT_ISSUES'], 'getSbomWebhookAction');
    return getSbomWebhookConfig(true, Boolean(payload.rotate), verifiedProject);
  }
  return peekSbomWebhookConfig(verifiedProject);
});

resolver.define('ingestCycloneDxAction', async (req: Request<Record<string, unknown>>) => {
  const { accountId, projectKey } = extractContextIds(req);
  requireUiActor(accountId, 'ingestCycloneDxAction');
  const payload = (req.payload ?? {}) as { projectKey?: unknown; rawBody?: unknown };
  if (typeof payload.rawBody !== 'string' || payload.rawBody.length === 0) {
    throw new ValidationError('rawBody must be a non-empty CycloneDX JSON string');
  }
  if (Buffer.byteLength(payload.rawBody, 'utf8') > MAX_SBOM_RAW_BODY_BYTES) {
    throw new ValidationError(
      `CycloneDX payload exceeds raw UTF-8 limit of ${MAX_SBOM_RAW_BODY_BYTES} bytes`,
    );
  }
  const verifiedProject = resolveVerifiedUiProjectKey(
    projectKey,
    optionalStringField(payload.projectKey, 'projectKey'),
    'ingestCycloneDxAction',
  );
  await requireJiraProjectPermission(verifiedProject, ['EDIT_ISSUES'], 'ingestCycloneDxAction');
  try {
    return await ingestCycloneDxSbom({
      projectKey: verifiedProject,
      actorId: accountId,
      rawBody: payload.rawBody,
    });
  } catch (err) {
    if (err instanceof ValidationError) {
      throw err;
    }
    if (err instanceof PartialSbomIngestionError) {
      throw new Error(
        `CycloneDX SBOM ingestion ${err.lifecycleState} (${err.sbomId}): ${err.committedComponents} component(s) and ${err.committedEdges} edge(s) persisted before interruption. Inspect SBOM documents for details.`,
      );
    }
    throw new Error('CycloneDX SBOM ingestion failed due to a storage error. Inspect SBOM documents before retrying.');
  }
});

resolver.define('setVulnerabilityPolicyAction', async (req: Request<Record<string, unknown>>) => {
  const { accountId, projectKey } = extractContextIds(req);
  requireUiActor(accountId, 'setVulnerabilityPolicyAction');
  const payload = (req.payload ?? {}) as { projectKey?: unknown; policy?: unknown };
  const verifiedProject = resolveVerifiedUiProjectKey(
    projectKey,
    optionalStringField(payload.projectKey, 'projectKey'),
    'setVulnerabilityPolicyAction',
  );
  await requireJiraProjectPermission(verifiedProject, ['EDIT_ISSUES'], 'setVulnerabilityPolicyAction');
  const policy = await setVulnerabilityGatePolicy(verifiedProject, payload.policy);
  await recordAuditEvent(
    verifiedProject,
    accountId,
    'VULNERABILITY_POLICY_UPDATED',
    `Updated vulnerability release gate policy: ${policy.mode} (severities: ${policy.blockOnAffectedSeverities.join(', ') || 'NONE'}, blockUnknown=${policy.blockOnUnknownApplicability})`,
    verifiedProject,
  );
  return { policy };
});

const VALID_APPLICABILITY_STATUSES = new Set<ApplicabilityStatus>([
  'AFFECTED',
  'NOT_AFFECTED',
  'FIXED',
  'UNKNOWN',
]);
const VALID_FIX_PROVENANCE = new Set<FixProvenance>([
  'VERIFIED_ADVISORY_FIELD',
  'UNVERIFIED_RECOMMENDATION',
  'NONE',
]);

resolver.define('triageFindingAction', async (req: Request<Record<string, unknown>>) => {
  const { accountId, projectKey } = extractContextIds(req);
  requireUiActor(accountId, 'triageFindingAction');
  const payload = (req.payload ?? {}) as {
    projectKey?: unknown;
    findingId?: unknown;
    applicabilityStatus?: unknown;
    fixedVersion?: unknown;
    fixProvenance?: unknown;
    recommendedUpgrade?: unknown;
    analysisDetail?: unknown;
  };
  const verifiedProject = resolveVerifiedUiProjectKey(
    projectKey,
    optionalStringField(payload.projectKey, 'projectKey'),
    'triageFindingAction',
  );
  await requireJiraProjectPermission(verifiedProject, ['EDIT_ISSUES'], 'triageFindingAction');
  const findingId = assertSafeId(assertNonEmptyText(payload.findingId, 'findingId', 64), 'findingId');
  const rawStatus = assertNonEmptyText(payload.applicabilityStatus, 'applicabilityStatus', 24).toUpperCase() as ApplicabilityStatus;
  if (!VALID_APPLICABILITY_STATUSES.has(rawStatus)) {
    throw new ValidationError('applicabilityStatus must be AFFECTED, NOT_AFFECTED, FIXED, or UNKNOWN');
  }
  let fixProvenance: FixProvenance | undefined;
  if (payload.fixProvenance !== undefined && payload.fixProvenance !== null && payload.fixProvenance !== '') {
    const rawProv = assertNonEmptyText(payload.fixProvenance, 'fixProvenance', 32).toUpperCase() as FixProvenance;
    if (!VALID_FIX_PROVENANCE.has(rawProv)) {
      throw new ValidationError('Invalid fixProvenance value');
    }
    fixProvenance = rawProv;
  }
  const fixedVersion =
    payload.fixedVersion === null
      ? null
      : payload.fixedVersion !== undefined
        ? assertNonEmptyText(payload.fixedVersion, 'fixedVersion', 128)
        : undefined;
  const recommendedUpgrade =
    payload.recommendedUpgrade === null
      ? null
      : typeof payload.recommendedUpgrade === 'string'
        ? payload.recommendedUpgrade.trim().slice(0, 512) || null
        : undefined;
  const analysisDetail =
    payload.analysisDetail === null
      ? null
      : typeof payload.analysisDetail === 'string'
        ? payload.analysisDetail.trim().slice(0, 1000) || null
        : undefined;

  const finding = await updateManualFindingTriage(
    {
      findingId,
      applicabilityStatus: rawStatus,
      fixedVersion,
      fixProvenance,
      recommendedUpgrade,
      analysisDetail,
      actorId: accountId,
    },
    verifiedProject,
  );
  await recordAuditEvent(
    finding.id,
    accountId,
    'FINDING_TRIAGE_UPDATED',
    `Manual finding triage set to ${finding.applicabilityStatus} for advisory ${finding.advisoryId}`,
    verifiedProject,
  );
  return { finding };
});

resolver.define('runWave75ReadOnlyDiagnostics', async (req: Request<Record<string, unknown>>) => {
  const { accountId, projectKey } = extractContextIds(req);
  requireUiActor(accountId, 'runWave75ReadOnlyDiagnostics');
  const strictProject = assertStrictAdminContextProjectKey(projectKey);
  const payload = (req.payload ?? {}) as { projectKey?: unknown; confirm?: unknown };
  const verifiedProject = resolveVerifiedUiProjectKey(
    strictProject,
    optionalStringField(payload.projectKey, 'projectKey'),
    'runWave75ReadOnlyDiagnostics',
  );
  assertDiagnosticConfirmToken(payload.confirm);
  await requireJiraProjectPermission(verifiedProject, ['ADMINISTER_PROJECTS'], 'runWave75ReadOnlyDiagnostics');

  const report = await runWave75ReadOnlyDiagnostics();
  console.info('[RecallTwin] Wave 7.5 read-only diagnostic completed', {
    runId: report.runId,
    createOk: report.kvsDiagnostics.createFailIfExists.passed,
    dupRejected: report.kvsDiagnostics.duplicateRejected.passed,
    ownerRenewOk: report.kvsDiagnostics.ownerRenew.passed,
    staleRenewRejected: report.kvsDiagnostics.staleRenewRejected.passed,
    staleDeleteRejected: report.kvsDiagnostics.staleDeleteRejected.passed,
    ownerDeleteOk: report.kvsDiagnostics.ownerDelete.passed,
    ttlStatus: report.kvsDiagnostics.ttlExpiryReacquire.status,
    pendingMigrationsCount: report.sqlReadOnlyDiagnostics.pendingMigrations.length,
    duplicateCheckpointsCount: report.sqlReadOnlyDiagnostics.duplicateCheckpoints.length,
  });
  return report;
});

export const uiResolverHandler = resolver.getDefinitions();
