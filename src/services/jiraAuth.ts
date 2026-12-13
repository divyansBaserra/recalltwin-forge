import api, { route } from '@forge/api';
import {
  assertJiraIssueKey,
  assertNonEmptyText,
  normalizeProjectKey,
  ValidationError,
} from '../domain/validation';

export type JiraPermissionKey =
  | 'BROWSE_PROJECTS'
  | 'EDIT_ISSUES'
  | 'CREATE_ISSUES'
  | 'ASSIGN_ISSUES'
  | 'ADMINISTER_PROJECTS';

export interface VerifiedJiraIssueTarget {
  key: string;
  summary: string;
  status: string;
  url: string;
  projectKey: string;
}

/**
 * Resolves and validates an authoritative Forge extension project key for mutations.
 * Rejects missing/'GLOBAL' scope and blocks client-supplied cross-project overrides.
 */
export function resolveVerifiedUiProjectKey(
  contextProjectKey: unknown,
  clientProjectKey: unknown,
  actionName: string,
): string {
  const rawContext = typeof contextProjectKey === 'string' ? contextProjectKey.trim() : '';
  const contextScope = rawContext ? normalizeProjectKey(rawContext) : 'GLOBAL';
  if (contextScope === 'GLOBAL') {
    throw new ValidationError(`Authoritative Jira project context is required for ${actionName}`);
  }

  if (typeof clientProjectKey === 'string' && clientProjectKey.trim().length > 0) {
    const clientScope = normalizeProjectKey(clientProjectKey);
    if (clientScope !== contextScope) {
      throw new ValidationError(
        `Cross-project request rejected for ${actionName}: target project ${clientScope} does not match active project ${contextScope}`,
      );
    }
  }
  return contextScope;
}

async function fetchJiraJson<T extends Record<string, unknown>>(
  endpoint: ReturnType<typeof route>,
  unavailableMsg: string,
  failedStatusMsg: string,
): Promise<T> {
  let res: { ok: boolean; json: () => Promise<unknown> };
  try {
    res = await api.asUser().requestJira(endpoint);
  } catch {
    throw new ValidationError(unavailableMsg);
  }
  if (!res.ok) {
    throw new ValidationError(failedStatusMsg);
  }
  let parsed: unknown;
  try {
    parsed = await res.json();
  } catch {
    throw new ValidationError(failedStatusMsg);
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new ValidationError(failedStatusMsg);
  }
  return parsed as T;
}

/**
 * Verifies the acting Forge user holds every required Jira permission on the exact
 * target project (and issue, when provided) via Jira's asUser() mypermissions API.
 */
export async function requireJiraProjectPermission(
  projectKey: string,
  permissions: JiraPermissionKey[],
  actionName: string,
  issueKey?: string,
): Promise<void> {
  const safeProject = assertNonEmptyText(projectKey, 'projectKey', 20);
  const scope = normalizeProjectKey(safeProject);
  if (scope === 'GLOBAL') {
    throw new ValidationError(`Jira project scope is required for ${actionName}`);
  }
  if (permissions.length === 0) {
    return;
  }

  const permCsv = Array.from(new Set(permissions)).join(',');
  const safeIssue = issueKey ? assertJiraIssueKey(issueKey.trim().toUpperCase()) : undefined;
  const endpoint = safeIssue
    ? route`/rest/api/3/mypermissions?permissions=${permCsv}&issueKey=${safeIssue}`
    : route`/rest/api/3/mypermissions?permissions=${permCsv}&projectKey=${scope}`;

  const body = await fetchJiraJson<{
    permissions?: Record<string, { havePermission?: boolean }>;
  }>(
    endpoint,
    `Unable to verify Jira permissions for ${actionName}`,
    `Jira permission verification failed for ${actionName}`,
  );
  for (const perm of permissions) {
    if (body.permissions?.[perm]?.havePermission !== true) {
      throw new ValidationError(`Jira ${perm} permission is required for ${actionName}`);
    }
  }
}

/**
 * Confirms the target Jira project exists and is accessible to the acting user before writes.
 */
export async function verifyJiraProjectCreateTarget(projectKey: string): Promise<void> {
  const safeProject = assertNonEmptyText(projectKey, 'projectKey', 20);
  const scope = normalizeProjectKey(safeProject);
  if (scope === 'GLOBAL') {
    throw new ValidationError('A valid Jira project key is required for Jira issue creation');
  }

  const meta = await fetchJiraJson<{ issueTypes?: unknown[] }>(
    route`/rest/api/3/issue/createmeta/${scope}/issuetypes`,
    `Unable to verify Jira project ${scope} before write`,
    `Jira project ${scope} was not found or is inaccessible`,
  );
  if (!Array.isArray(meta.issueTypes) || meta.issueTypes.length === 0) {
    throw new ValidationError(`No creatable issue types are available in Jira project ${scope}`);
  }
}

function parseStrictJiraProjectKey(raw: unknown): string | null {
  if (typeof raw !== 'string') {
    return null;
  }
  const trimmed = raw.trim().toUpperCase();
  if (trimmed.length === 0 || trimmed === 'GLOBAL' || !/^[A-Z][A-Z0-9_]{0,19}$/.test(trimmed)) {
    return null;
  }
  return trimmed;
}

async function fetchAuthorizedJiraIssueRaw(safeKey: string): Promise<VerifiedJiraIssueTarget> {
  const data = await fetchJiraJson<{
    key?: string;
    fields?: {
      summary?: string;
      status?: { name?: string };
      project?: { key?: unknown };
    };
  }>(
    route`/rest/api/3/issue/${safeKey}?fields=summary,status,project`,
    `Unable to verify Jira issue ${safeKey}`,
    `Jira issue ${safeKey} not found or inaccessible to current user`,
  );
  const actualKey = typeof data.key === 'string' && data.key.trim() ? data.key.trim().toUpperCase() : safeKey;
  const actualProject = parseStrictJiraProjectKey(data.fields?.project?.key);
  if (!actualProject) {
    throw new ValidationError(`Jira issue ${safeKey} does not expose a valid Jira project scope`);
  }

  return {
    key: actualKey,
    summary: data.fields?.summary ?? `Linked issue ${actualKey}`,
    status: data.fields?.status?.name ?? 'IN_PROGRESS',
    url: `/browse/${actualKey}`,
    projectKey: actualProject,
  };
}

/**
 * Fetches an accessible Jira issue via asUser() and asserts it belongs to the expected project.
 */
export async function verifyJiraIssueTarget(
  issueKey: string,
  expectedProjectKey: string,
): Promise<VerifiedJiraIssueTarget> {
  const safeKey = assertJiraIssueKey(issueKey.trim().toUpperCase());
  const expectedScope = normalizeProjectKey(expectedProjectKey);
  if (expectedScope === 'GLOBAL') {
    throw new ValidationError('Expected Jira project scope is required to verify issue ownership');
  }

  const issue = await fetchAuthorizedJiraIssueRaw(safeKey);
  if (issue.projectKey !== expectedScope) {
    throw new ValidationError(
      `Jira issue ${safeKey} belongs to project ${issue.projectKey}, not ${expectedScope}`,
    );
  }

  return issue;
}

export interface RovoActionPayloadContext {
  cloudId?: string;
  moduleKey?: string;
  accountId?: string;
  issueKey?: string;
  jira?: { issueKey?: string; issueId?: string; projectKey?: string };
  extension?: {
    issueKey?: string;
    projectKey?: string;
    issue?: { key?: string };
    project?: { key?: string };
  };
  principal?: { accountId?: string };
}

export interface ForgeRovoRuntimeContext {
  principal?: { accountId?: string };
  installContext?: string;
  installation?: unknown;
}

export interface AuthorizedRovoMutationContext {
  actorId: string;
  projectKey: string;
  issueKey?: string;
}

export interface AuthorizedRovoReadContext {
  projectKey: string;
  issueKey?: string;
}

interface ParsedRovoRequestScopes {
  contextProject?: string;
  contextIssue?: string;
  clientProject?: string;
  clientIssue?: string;
}

function parseStrictProjectCandidate(raw: unknown, label: string, actionName: string): string | undefined {
  if (raw === undefined || raw === null) {
    return undefined;
  }
  if (typeof raw !== 'string') {
    throw new ValidationError(
      `Authoritative Jira project context is required for ${actionName}: ${label} projectKey must be a string`,
    );
  }
  if (raw.trim().length === 0) {
    return undefined;
  }
  const strict = parseStrictJiraProjectKey(raw);
  if (!strict) {
    throw new ValidationError(
      `Authoritative Jira project context is required for ${actionName}: valid non-GLOBAL Jira projectKey is required (${label})`,
    );
  }
  return strict;
}

function parseStrictIssueCandidate(raw: unknown, label: string): string | undefined {
  if (raw === undefined || raw === null) {
    return undefined;
  }
  if (typeof raw !== 'string') {
    throw new ValidationError(`${label} must be a string`);
  }
  const trimmed = raw.trim().toUpperCase();
  if (trimmed.length === 0) {
    return undefined;
  }
  return assertJiraIssueKey(trimmed);
}

function parseRovoRequestScopes(
  payload: {
    input?: Record<string, unknown>;
    context?: RovoActionPayloadContext;
    [key: string]: unknown;
  },
  actionName: string,
): ParsedRovoRequestScopes {
  const contextProjects = [
    parseStrictProjectCandidate(payload.context?.jira?.projectKey, 'context.jira.projectKey', actionName),
    parseStrictProjectCandidate(payload.context?.extension?.projectKey, 'context.extension.projectKey', actionName),
    parseStrictProjectCandidate(payload.context?.extension?.project?.key, 'context.extension.project.key', actionName),
  ].filter((v): v is string => Boolean(v));
  const uniqueContextProjects = Array.from(new Set(contextProjects));
  if (uniqueContextProjects.length > 1) {
    throw new ValidationError(
      `Conflicting Jira project keys in Rovo context for ${actionName}: ${uniqueContextProjects.join(' vs ')}`,
    );
  }
  const contextProject = uniqueContextProjects[0];

  const contextIssues = [
    parseStrictIssueCandidate(payload.context?.jira?.issueKey, 'context.jira.issueKey'),
    parseStrictIssueCandidate(payload.context?.extension?.issueKey, 'context.extension.issueKey'),
    parseStrictIssueCandidate(payload.context?.extension?.issue?.key, 'context.extension.issue.key'),
    parseStrictIssueCandidate(payload.context?.issueKey, 'context.issueKey'),
  ].filter((v): v is string => Boolean(v));
  const uniqueContextIssues = Array.from(new Set(contextIssues));
  if (uniqueContextIssues.length > 1) {
    throw new ValidationError(
      `Conflicting Jira issue keys in Rovo context for ${actionName}: ${uniqueContextIssues.join(' vs ')}`,
    );
  }
  const contextIssue = uniqueContextIssues[0];

  const inputProj = parseStrictProjectCandidate(payload.input?.projectKey, 'input.projectKey', actionName);
  const topProj = parseStrictProjectCandidate(payload.projectKey, 'projectKey', actionName);
  if (inputProj && topProj && inputProj !== topProj) {
    throw new ValidationError(
      `Conflicting Jira project keys in request for ${actionName}: ${inputProj} vs ${topProj}`,
    );
  }
  const clientProject = inputProj ?? topProj;

  const inputIssue = parseStrictIssueCandidate(payload.input?.issueKey, 'input.issueKey');
  const topIssue = parseStrictIssueCandidate(payload.issueKey, 'issueKey');
  if (inputIssue && topIssue && inputIssue !== topIssue) {
    throw new ValidationError(
      `Conflicting Jira issue keys in request for ${actionName}: ${inputIssue} vs ${topIssue}`,
    );
  }
  const clientIssue = inputIssue ?? topIssue;

  if (contextIssue && clientIssue && contextIssue !== clientIssue) {
    throw new ValidationError(`issueKey ${clientIssue} does not match active Jira issue ${contextIssue}`);
  }

  return { contextProject, contextIssue, clientProject, clientIssue };
}

function resolveRovoActorId(
  payloadContext: RovoActionPayloadContext | undefined,
  runtimeContext: ForgeRovoRuntimeContext | undefined,
): string {
  const rtRaw = runtimeContext?.principal?.accountId;
  const ctxPrincipalRaw = payloadContext?.principal?.accountId;
  const ctxAccountRaw = payloadContext?.accountId;

  for (const [label, val] of [
    ['runtime principal accountId', rtRaw],
    ['payload context principal accountId', ctxPrincipalRaw],
    ['payload context accountId', ctxAccountRaw],
  ] as const) {
    if (val !== undefined && val !== null && typeof val !== 'string') {
      throw new ValidationError(`${label} must be a string`);
    }
  }

  const rtId = typeof rtRaw === 'string' && rtRaw.trim().length > 0 ? rtRaw.trim() : undefined;
  const ctxId =
    typeof ctxPrincipalRaw === 'string' && ctxPrincipalRaw.trim().length > 0
      ? ctxPrincipalRaw.trim()
      : undefined;
  const evtId =
    typeof ctxAccountRaw === 'string' && ctxAccountRaw.trim().length > 0 ? ctxAccountRaw.trim() : undefined;

  if (ctxId && evtId && ctxId !== evtId) {
    throw new ValidationError('Conflicting actor accountId values in Rovo request context');
  }
  const payloadActor = ctxId ?? evtId;

  if (runtimeContext === undefined || !rtId) {
    throw new ValidationError(
      'Authenticated Forge runtime principal accountId is required',
    );
  }
  if (payloadActor && payloadActor !== rtId) {
    throw new ValidationError('Conflicting principal accountId between Forge runtime and payload context');
  }
  return rtId;
}

/**
 * Reusable server-side authorization guard for mutating Rovo actions.
 * Always requires Forge's trusted 2nd-argument runtimeContext.principal.accountId
 * (never falling back to payload actor fields), validates platform project/issue context,
 * checks optional payload actor consistency, verifies Jira issue ownership, and enforces EDIT_ISSUES.
 */
export async function authorizeRovoMutationContext(
  payload: {
    input?: Record<string, unknown>;
    context?: RovoActionPayloadContext;
    [key: string]: unknown;
  },
  actionName: string,
  runtimeContext?: ForgeRovoRuntimeContext,
): Promise<AuthorizedRovoMutationContext> {
  const actorId = resolveRovoActorId(payload.context, runtimeContext);
  const { contextProject, contextIssue, clientProject, clientIssue } = parseRovoRequestScopes(
    payload,
    actionName,
  );

  let verifiedProject: string;
  let verifiedIssueTarget: VerifiedJiraIssueTarget | undefined;
  if (contextProject) {
    if (clientProject && clientProject !== contextProject) {
      throw new ValidationError(
        `Cross-project request rejected for ${actionName}: target project ${clientProject} does not match active project ${contextProject}`,
      );
    }
    verifiedProject = contextProject;
    const targetIssueKey = contextIssue ?? clientIssue;
    if (targetIssueKey) {
      verifiedIssueTarget = await verifyJiraIssueTarget(targetIssueKey, verifiedProject);
    }
  } else if (contextIssue) {
    // Live Rovo Jira issue conversations may provide issueKey without projectKey; derive project from Jira asUser().
    verifiedIssueTarget = await fetchAuthorizedJiraIssueRaw(contextIssue);
    verifiedProject = verifiedIssueTarget.projectKey;
    if (clientProject && clientProject !== verifiedProject) {
      throw new ValidationError(
        `Cross-project request rejected for ${actionName}: target project ${clientProject} does not match active project ${verifiedProject}`,
      );
    }
  } else {
    throw new ValidationError(`Authoritative Jira project context is required for ${actionName}`);
  }

  await requireJiraProjectPermission(verifiedProject, ['EDIT_ISSUES'], actionName, verifiedIssueTarget?.key);
  return {
    actorId,
    projectKey: verifiedProject,
    ...(verifiedIssueTarget ? { issueKey: verifiedIssueTarget.key } : {}),
  };
}

/**
 * Authorizes project-scoped Rovo read actions against Forge context and Jira BROWSE_PROJECTS.
 * Never trusts caller-supplied projectKey or issue-key prefix alone and never falls back to GLOBAL.
 */
export async function authorizeRovoReadContext(
  payload: {
    input?: Record<string, unknown>;
    context?: RovoActionPayloadContext;
    [key: string]: unknown;
  },
  actionName: string,
  options?: { allowCallerIssueResolution?: boolean },
): Promise<AuthorizedRovoReadContext> {
  const { contextProject, contextIssue, clientProject, clientIssue } = parseRovoRequestScopes(
    payload,
    actionName,
  );

  let verifiedProject: string;
  let verifiedIssueTarget: VerifiedJiraIssueTarget | undefined;
  if (contextProject) {
    if (clientProject && clientProject !== contextProject) {
      throw new ValidationError(
        `Cross-project request rejected for ${actionName}: target project ${clientProject} does not match active project ${contextProject}`,
      );
    }
    verifiedProject = contextProject;
    if (contextIssue) {
      verifiedIssueTarget = await verifyJiraIssueTarget(contextIssue, verifiedProject);
    }
  } else if (contextIssue) {
    verifiedIssueTarget = await fetchAuthorizedJiraIssueRaw(contextIssue);
    verifiedProject = verifiedIssueTarget.projectKey;
    if (clientProject && clientProject !== verifiedProject) {
      throw new ValidationError(
        `Cross-project request rejected for ${actionName}: target project ${clientProject} does not match active project ${verifiedProject}`,
      );
    }
  } else if (options?.allowCallerIssueResolution && clientIssue) {
    verifiedIssueTarget = await fetchAuthorizedJiraIssueRaw(clientIssue);
    verifiedProject = verifiedIssueTarget.projectKey;
    if (clientProject && clientProject !== verifiedProject) {
      throw new ValidationError(
        `Cross-project request rejected for ${actionName}: target project ${clientProject} does not match active project ${verifiedProject}`,
      );
    }
  } else {
    throw new ValidationError(`Authoritative Jira project context is required for ${actionName}`);
  }

  await requireJiraProjectPermission(
    verifiedProject,
    ['BROWSE_PROJECTS'],
    actionName,
    verifiedIssueTarget?.key,
  );
  return {
    projectKey: verifiedProject,
    ...(verifiedIssueTarget ? { issueKey: verifiedIssueTarget.key } : {}),
  };
}

export interface AuthorizedRovoSmeReadContext extends AuthorizedRovoReadContext {
  actorId: string;
}

/**
 * Authorizes Rovo SME recommendation reads.
 * Requires Forge's 2nd-arg runtimeContext.principal.accountId (never trusting payload.context.accountId),
 * authoritative non-GLOBAL Jira project context, and BROWSE_PROJECTS before any Jira/TWG/KVS read.
 */
export async function authorizeRovoSmeReadContext(
  payload: {
    input?: Record<string, unknown>;
    context?: RovoActionPayloadContext;
    [key: string]: unknown;
  },
  actionName: string,
  runtimeContext?: ForgeRovoRuntimeContext,
): Promise<AuthorizedRovoSmeReadContext> {
  const actorId = resolveRovoActorId(payload.context, runtimeContext);
  const readCtx = await authorizeRovoReadContext(payload, actionName);
  return { actorId, ...readCtx };
}
