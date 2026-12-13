import api, { route } from '@forge/api';
import { randomUUID } from 'node:crypto';
import { kvs } from '@forge/kvs';
import { graph } from '@forge/teamwork-graph';
import {
  Assembly,
  ComponentLot,
  LinkedArtifact,
  LotEdge,
  RankedSme,
  SmeCandidate,
  Supplier,
} from '../domain/types';
import { rankUnloadedSme } from '../domain/blastRadius';
import { ValidationError } from '../domain/validation';

const CONNECTION_KVS_KEY = 'twg:activeConnectionId';
const SYNC_STATUS_KVS_KEY = 'twg:lastSyncSummary';
const CONNECTION_EPOCH_KVS_KEY = 'twg:connectionEpoch';
const PROJECT_STATUS_KVS_PREFIX = 'twg:projectStatus:';
const MAX_CONNECTOR_BATCH = 100;
const MAX_TEAMS_SCAN = 6;
const MAX_TEAM_MEMBERS = 12;

export type TwgSyncHealth = 'DISCONNECTED' | 'DISABLED' | 'SYNCED' | 'PARTIAL' | 'FAILED';

const VALID_TWG_SYNC_HEALTH: ReadonlySet<TwgSyncHealth> = new Set([
  'DISCONNECTED',
  'DISABLED',
  'SYNCED',
  'PARTIAL',
  'FAILED',
]);

export interface ProjectTwgStatus {
  connected: boolean;
  syncHealth: TwgSyncHealth;
  lastSyncSummary: string | null;
  updatedAt: string;
  connectionEpoch?: string | null;
}

export interface TwgScopedPrincipal {
  type: 'USER';
  atlassianAccountId: string;
}

export interface TwgSyncOptions {
  scopedPrincipals?: readonly TwgScopedPrincipal[];
}

function parseStrictTwgProjectKey(projectKey: unknown): string | null {
  if (typeof projectKey !== 'string') {
    return null;
  }
  const trimmed = projectKey.trim().toUpperCase();
  if (trimmed.length === 0 || trimmed === 'GLOBAL' || !/^[A-Z][A-Z0-9_]{0,19}$/.test(trimmed)) {
    return null;
  }
  return trimmed;
}

function requireStrictTwgProjectKey(projectKey: unknown): string {
  const parsed = parseStrictTwgProjectKey(projectKey);
  if (!parsed) {
    throw new ValidationError('Authoritative non-GLOBAL Jira projectKey is required for Teamwork Graph SME lookup');
  }
  return parsed;
}

function projectTwgStatusKvsKey(projectKey: string): string {
  return `${PROJECT_STATUS_KVS_PREFIX}${projectKey}`;
}

export async function readProjectTwgStatus(projectKey: unknown): Promise<ProjectTwgStatus> {
  const safeProject = requireStrictTwgProjectKey(projectKey);
  const raw = await kvs.get<unknown>(projectTwgStatusKvsKey(safeProject));
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { connected: false, syncHealth: 'DISCONNECTED', lastSyncSummary: null, updatedAt: '' };
  }
  const obj = raw as {
    connected?: unknown;
    syncHealth?: unknown;
    lastSyncSummary?: unknown;
    updatedAt?: unknown;
    connectionEpoch?: unknown;
  };
  const storedConnected = obj.connected === true;
  if (!storedConnected) {
    return { connected: false, syncHealth: 'DISCONNECTED', lastSyncSummary: null, updatedAt: '' };
  }
  const activeEpoch = await kvs.get<unknown>(CONNECTION_EPOCH_KVS_KEY);
  const storedEpoch = typeof obj.connectionEpoch === 'string' && obj.connectionEpoch.length > 0
    ? obj.connectionEpoch
    : null;
  if (typeof activeEpoch !== 'string' || activeEpoch.length === 0 || !storedEpoch || storedEpoch !== activeEpoch) {
    return { connected: false, syncHealth: 'DISCONNECTED', lastSyncSummary: null, updatedAt: '' };
  }
  const syncHealth = typeof obj.syncHealth === 'string' && VALID_TWG_SYNC_HEALTH.has(obj.syncHealth as TwgSyncHealth)
    ? (obj.syncHealth as TwgSyncHealth)
    : 'DISABLED';
  const lastSyncSummary = typeof obj.lastSyncSummary === 'string' && obj.lastSyncSummary.trim().length > 0
    ? obj.lastSyncSummary
    : null;
  const updatedAt = typeof obj.updatedAt === 'string' ? obj.updatedAt : '';
  return { connected: true, syncHealth, lastSyncSummary, updatedAt };
}

async function writeProjectTwgStatus(projectKey: string, status: ProjectTwgStatus): Promise<void> {
  await kvs.set(projectTwgStatusKvsKey(projectKey), status);
}

export interface TwgContextSnapshot {
  source: 'TEAMWORK_GRAPH' | 'JIRA_FALLBACK';
  userTeams: Array<{ id: string; displayName: string }>;
  userGoalsCount: number;
  assignedWorkItemsCount: number;
  rankedSmes: RankedSme[];
  connectorConnected: boolean;
  syncHealth?: TwgSyncHealth;
  lastSyncSummary: string | null;
  diagnosticNote?: string;
}

interface ConnectionChangeRequest {
  action: 'CREATED' | 'UPDATED' | 'DELETED';
  connectionId: string;
}

const USER_CONTEXT_QUERY = `
  query recalltwin_getUserContext($userId: ID!, $first: Int) {
    atlassianUserInTeams(userId: $userId, first: $first) {
      edges {
        node {
          ... on AtlassianTeam {
            id
            displayName
          }
        }
      }
    }
    atlassianUserAssignedJiraWorkItems(userId: $userId, first: $first) {
      edges {
        node {
          ... on JiraWorkItem {
            id
            key
            summary
          }
        }
      }
    }
    atlassianUserGoalsAndProjects(userId: $userId, first: $first) {
      edges {
        node {
          __typename
        }
      }
    }
  }
`;

const TEAM_MEMBERS_QUERY = `
  query recalltwin_getTeamMembers($teamId: ID!, $first: Int) {
    atlassianTeamMembers(teamId: $teamId, first: $first) {
      edges {
        node {
          ... on AtlassianUser {
            id
            accountId
            name
          }
        }
      }
    }
  }
`;

const USER_LOAD_QUERY = `
  query recalltwin_getUserLoad($userId: ID!, $first: Int) {
    atlassianUserAssignedJiraWorkItems(userId: $userId, first: $first) {
      edges {
        node {
          ... on JiraWorkItem {
            id
          }
        }
      }
    }
  }
`;

interface TwgGraphPayload {
  atlassianUserInTeams?: { edges?: Array<{ node?: { id?: string; displayName?: string } }> };
  atlassianUserAssignedJiraWorkItems?: {
    edges?: Array<{ node?: { id?: string; key?: string; summary?: string } }>;
  };
  atlassianUserGoalsAndProjects?: { edges?: Array<{ node?: { __typename?: string } }> };
  atlassianTeamMembers?: { edges?: Array<{ node?: { id?: string; accountId?: string; name?: string } }> };
}

async function queryTwg(
  query: string,
  variables: Record<string, unknown>,
): Promise<{ data: TwgGraphPayload | null; note?: string }> {
  try {
    const res = await api.asUser().requestTeamworkGraph(query, variables);
    if (!res.ok) {
      console.warn('[RecallTwin] TWG query returned non-OK status', { status: res.status });
      return { data: null, note: `Teamwork Graph HTTP ${res.status}; using Jira user fallback.` };
    }
    const json = (await res.json()) as { data?: TwgGraphPayload; errors?: Array<{ message?: string }> };
    if (!json.data) {
      const msg = json.errors?.[0]?.message ?? 'empty data';
      console.warn('[RecallTwin] TWG query returned no data', { msg });
      return { data: null, note: `Teamwork Graph unavailable (${msg}); using Jira user fallback.` };
    }
    return { data: json.data };
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'unknown error';
    console.warn('[RecallTwin] TWG query failed', { msg });
    return { data: null, note: `Teamwork Graph fallback active: ${msg}` };
  }
}

async function fetchFallbackJiraCandidates(projectKey: string): Promise<SmeCandidate[]> {
  const safeProject = requireStrictTwgProjectKey(projectKey);
  try {
    const [usersRes, issuesRes] = await Promise.all([
      api.asUser().requestJira(route`/rest/api/3/user/assignable/search?project=${safeProject}&maxResults=10`),
      api.asUser().requestJira(
        route`/rest/api/3/search/jql?jql=${`project = "${safeProject}" AND statusCategory != Done`}&maxResults=50&fields=assignee`,
      ),
    ]);
    if (!usersRes.ok) {
      console.warn('[RecallTwin] Jira fallback user search non-OK', { status: usersRes.status });
      return [];
    }

    const loadByAccount = new Map<string, number>();
    if (issuesRes.ok) {
      const body = (await issuesRes.json()) as {
        issues?: Array<{ fields?: { assignee?: { accountId?: string } | null } }>;
      };
      for (const issue of body.issues ?? []) {
        const assigneeId = issue.fields?.assignee?.accountId;
        if (assigneeId) {
          loadByAccount.set(assigneeId, (loadByAccount.get(assigneeId) ?? 0) + 1);
        }
      }
    }

    const users = (await usersRes.json()) as Array<{
      accountId?: string;
      displayName?: string;
      accountType?: string;
      active?: boolean;
    }>;
    const humanUsers = users
      .filter((u) => u.accountId && u.accountType !== 'app' && u.accountType !== 'customer' && u.active !== false)
      .slice(0, 8);
    return humanUsers.map((u, i) => {
      const accountId = u.accountId as string;
      return {
        accountId,
        displayName: u.displayName ?? accountId,
        teamName: `${safeProject} Quality Ops`,
        activeJiraCount: loadByAccount.get(accountId) ?? 0,
        domainMatchScore: 34 - i * 2,
      };
    });
  } catch (err) {
    console.warn('[RecallTwin] Jira fallback user lookup error', {
      msg: err instanceof Error ? err.message : 'unknown',
    });
    return [];
  }
}

export async function fetchTeamworkContext(
  accountId: string,
  _cloudId: string,
  projectKey?: string,
  options?: { includeProjectSyncStatus?: boolean },
): Promise<TwgContextSnapshot> {
  const safeProject = requireStrictTwgProjectKey(projectKey);
  const cleanAccount = accountId.trim();
  const projectStatus = options?.includeProjectSyncStatus
    ? await readProjectTwgStatus(safeProject)
    : { connected: false, syncHealth: 'DISCONNECTED' as TwgSyncHealth, lastSyncSummary: null, updatedAt: '' };
  const activeConnection = projectStatus.connected;
  const syncHealth = projectStatus.syncHealth;
  const lastSyncSummary = projectStatus.lastSyncSummary;
  if (!cleanAccount || cleanAccount === 'unknown-user') {
    const fallback = await fetchFallbackJiraCandidates(safeProject);
    return {
      source: 'JIRA_FALLBACK',
      userTeams: [],
      userGoalsCount: 0,
      assignedWorkItemsCount: 0,
      rankedSmes: rankUnloadedSme(fallback),
      connectorConnected: Boolean(activeConnection),
      syncHealth,
      lastSyncSummary,
      diagnosticNote: 'Authenticated accountId missing; using Jira project fallback candidates.',
    };
  }
  const userAri = `ari:cloud:identity::user/${cleanAccount}`;
  const twgResult = await queryTwg(USER_CONTEXT_QUERY, { userId: userAri, first: 25 });
  const data = twgResult.data;

  if (!data) {
    const fallback = await fetchFallbackJiraCandidates(safeProject);
    return {
      source: 'JIRA_FALLBACK',
      userTeams: [],
      userGoalsCount: 0,
      assignedWorkItemsCount: 0,
      rankedSmes: rankUnloadedSme(fallback),
      connectorConnected: Boolean(activeConnection),
      syncHealth,
      lastSyncSummary,
      diagnosticNote: twgResult.note,
    };
  }

  const teamEdges: Array<{ node?: { id?: string; displayName?: string } }> =
    data.atlassianUserInTeams?.edges ?? [];
  const userTeams = teamEdges
    .map((e) => e.node)
    .filter((n): n is { id: string; displayName: string } => Boolean(n?.id && n?.displayName))
    .slice(0, MAX_TEAMS_SCAN);

  const teamMemberResults = await Promise.all(
    userTeams.map(async (team) => {
      const memberRes = await queryTwg(TEAM_MEMBERS_QUERY, { teamId: team.id, first: MAX_TEAM_MEMBERS });
      const memberEdges: Array<{ node?: { id?: string; accountId?: string; name?: string } }> =
        memberRes.data?.atlassianTeamMembers?.edges ?? [];
      return memberEdges
        .slice(0, MAX_TEAM_MEMBERS)
        .map((e) => e.node)
        .filter((m): m is { id: string; accountId: string; name?: string } => Boolean(m?.id && m?.accountId))
        .map((m) => ({ ...m, teamName: team.displayName }));
    }),
  );

  const uniqueMembers = Array.from(
    new Map(teamMemberResults.flat().map((m) => [m.accountId, m])).values(),
  ).slice(0, MAX_TEAM_MEMBERS);

  const candidates: SmeCandidate[] = await Promise.all(
    uniqueMembers.map(async (m) => {
      const loadRes = await queryTwg(USER_LOAD_QUERY, { userId: m.id, first: 25 });
      const activeJiraCount = loadRes.data?.atlassianUserAssignedJiraWorkItems?.edges?.length ?? 0;
      return {
        accountId: m.accountId,
        displayName: m.name ?? m.accountId,
        teamName: m.teamName,
        activeJiraCount,
        domainMatchScore: 36,
      };
    }),
  );

  const finalCandidates = candidates.length > 0 ? candidates : await fetchFallbackJiraCandidates(safeProject);
  return {
    source: 'TEAMWORK_GRAPH',
    userTeams,
    userGoalsCount: data.atlassianUserGoalsAndProjects?.edges?.length ?? 0,
    assignedWorkItemsCount: data.atlassianUserAssignedJiraWorkItems?.edges?.length ?? 0,
    rankedSmes: rankUnloadedSme(finalCandidates),
    connectorConnected: Boolean(activeConnection),
    syncHealth,
    lastSyncSummary,
    diagnosticNote:
      candidates.length === 0
        ? 'Teamwork Graph query succeeded (0 Atlassian Teams configured yet; SMEs supplemented from Jira project).'
        : undefined,
  };
}

export interface TwgSyncContext {
  suppliers?: Supplier[];
  assemblies?: Assembly[];
  artifacts?: LinkedArtifact[];
  edges?: LotEdge[];
}

async function resolveSiteBaseUrl(): Promise<string> {
  try {
    const res = await api.asUser().requestJira(route`/rest/api/3/serverInfo`);
    if (res.ok) {
      const info = (await res.json()) as { baseUrl?: string };
      if (typeof info.baseUrl === 'string' && info.baseUrl.startsWith('https://')) {
        return info.baseUrl.replace(/\/+$/, '');
      }
    }
  } catch {
    // Non-fatal; fallback keeps connector ingestion functioning even if serverInfo is unavailable.
  }
  return 'https://home.atlassian.com';
}

export function buildTwgLotDocumentPayload(
  lot: ComponentLot,
  siteBaseUrl: string,
  context?: TwgSyncContext,
): {
  id: string;
  displayName: string;
  url: string;
  contentText: string;
} {
  const supplier = context?.suppliers?.find((s) => s.id === lot.supplierId);
  const assemblies = (context?.assemblies ?? []).filter((a) => a.lotIds.includes(lot.id));
  const linkedIssueIds = new Set(
    (context?.edges ?? [])
      .filter((e) => e.sourceId === lot.id && e.relation === 'TRACKED_IN_JIRA')
      .map((e) => e.targetId),
  );
  const linkedIssues = (context?.artifacts ?? []).filter(
    (a) => a.kind === 'JIRA_ISSUE' && linkedIssueIds.has(a.id),
  );
  const primaryIssue = linkedIssues[0];
  const deepUrl =
    primaryIssue?.url && primaryIssue.url.startsWith('/')
      ? `${siteBaseUrl}${primaryIssue.url}`
      : primaryIssue
        ? `${siteBaseUrl}/browse/${primaryIssue.externalKey}`
        : `${siteBaseUrl}/jira/your-work`;

  const supplierText = supplier ? `${supplier.name} (${supplier.region})` : lot.supplierId;
  const asmText =
    assemblies.length > 0
      ? assemblies.map((a) => `${a.name} [${a.regulatedStandard.replace(/_/g, ' ')}]`).join('; ')
      : 'None assigned';
  const issueText =
    linkedIssues.length > 0 ? linkedIssues.map((i) => i.externalKey).join(', ') : 'Unlinked';

  return {
    id: `recalltwin-${lot.id}`,
    displayName: `${lot.lotCode} - ${lot.partName} [${lot.status}]`,
    url: deepUrl,
    contentText: [
      `Component Lot ${lot.lotCode} (${lot.partNumber} ${lot.partName})`,
      `Disposition: ${lot.status}`,
      `Supplier: ${supplierText}`,
      `Affected Assemblies: ${asmText}`,
      `Jira Gates: ${issueText}`,
      `Exposure: ${lot.unitCount} units at $${lot.unitCostUsd}/unit`,
    ].join(' | '),
  };
}

function validateScopedTwgPrincipals(principals: unknown): TwgScopedPrincipal[] {
  if (!Array.isArray(principals) || principals.length === 0 || principals.length > 100) {
    throw new ValidationError('Teamwork Graph object publication requires 1 to 100 explicit USER principals');
  }
  const verified: TwgScopedPrincipal[] = [];
  for (const entry of principals) {
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
      throw new ValidationError('Invalid Teamwork Graph principal object');
    }
    const candidate = entry as { type?: unknown; atlassianAccountId?: unknown };
    if (candidate.type === 'EVERYONE') {
      throw new ValidationError('EVERYONE Teamwork Graph ACLs are forbidden without verified Jira permission replication');
    }
    if (candidate.type !== 'USER') {
      throw new ValidationError('Only explicit USER principals are permitted for Teamwork Graph objects');
    }
    if (typeof candidate.atlassianAccountId !== 'string') {
      throw new ValidationError('Teamwork Graph USER principal requires atlassianAccountId');
    }
    const trimmedAccount = candidate.atlassianAccountId.trim();
    if (trimmedAccount.length === 0 || trimmedAccount.length > 128 || /\s/.test(trimmedAccount)) {
      throw new ValidationError('Invalid Teamwork Graph USER principal atlassianAccountId');
    }
    verified.push({ type: 'USER', atlassianAccountId: trimmedAccount });
  }
  return verified;
}

async function resolveOrInitConnectionEpoch(): Promise<string> {
  const existing = await kvs.get<unknown>(CONNECTION_EPOCH_KVS_KEY);
  if (typeof existing === 'string' && existing.length > 0) {
    return existing;
  }
  const created = randomUUID();
  await kvs.set(CONNECTION_EPOCH_KVS_KEY, created);
  return created;
}

export async function syncLotsToTeamworkGraph(
  lots: ComponentLot[],
  context?: TwgSyncContext,
  projectKey?: string,
  options?: TwgSyncOptions,
): Promise<{
  synced: boolean;
  accepted: number;
  rejected: number;
  syncHealth: TwgSyncHealth;
  message: string;
}> {
  const safeProject = parseStrictTwgProjectKey(projectKey);
  const now = new Date().toISOString();
  const verifiedPrincipals = options?.scopedPrincipals !== undefined
    ? validateScopedTwgPrincipals(options.scopedPrincipals)
    : null;
  const connectionId = await kvs.get<string>(CONNECTION_KVS_KEY);
  if (!connectionId) {
    if (safeProject) {
      await writeProjectTwgStatus(safeProject, {
        connected: false,
        syncHealth: 'DISCONNECTED',
        lastSyncSummary: null,
        updatedAt: now,
      });
    }
    return {
      synced: false,
      accepted: 0,
      rejected: 0,
      syncHealth: 'DISCONNECTED',
      message: 'Teamwork Graph connector not yet connected in Atlassian Administration -> Connected apps.',
    };
  }

  const connectionEpoch = await resolveOrInitConnectionEpoch();
  const batch = lots.slice(0, MAX_CONNECTOR_BATCH);

  if (!verifiedPrincipals) {
    const disabledMsg =
      'Teamwork Graph object ingestion is disabled pending verified project ACL enforcement (no objects published).';
    console.warn('[RecallTwin] Teamwork Graph object ingestion skipped (fail-closed): EVERYONE ACL disabled', {
      projectKey: safeProject ?? 'UNSCOPED',
      requestedLots: batch.length,
    });
    if (safeProject) {
      await writeProjectTwgStatus(safeProject, {
        connected: true,
        syncHealth: 'DISABLED',
        lastSyncSummary: `${now} | ${disabledMsg}`,
        updatedAt: now,
        connectionEpoch,
      });
    }
    return {
      synced: false,
      accepted: 0,
      rejected: 0,
      syncHealth: 'DISABLED',
      message: disabledMsg,
    };
  }

  if (batch.length === 0) {
    const emptyMsg = 'No component lots available to sync.';
    if (safeProject) {
      await writeProjectTwgStatus(safeProject, {
        connected: true,
        syncHealth: 'SYNCED',
        lastSyncSummary: `${now} | ${emptyMsg}`,
        updatedAt: now,
        connectionEpoch,
      });
    }
    return { synced: true, accepted: 0, rejected: 0, syncHealth: 'SYNCED', message: emptyMsg };
  }

  try {
    const siteBaseUrl = await resolveSiteBaseUrl();
    const result = await graph.setObjects({
      connectionId,
      objects: batch.map((lot) => {
        const doc = buildTwgLotDocumentPayload(lot, siteBaseUrl, context);
        return {
          schemaVersion: '1.0',
          id: doc.id,
          updateSequenceNumber: Date.now(),
          displayName: doc.displayName,
          url: doc.url,
          createdAt: now,
          lastUpdatedAt: now,
          permissions: [{
            accessControls: [{
              principals: verifiedPrincipals.map((p) => ({
                type: 'USER' as const,
                atlassianAccountId: p.atlassianAccountId,
              })),
            }],
          }],
          'atlassian:document': {
            type: { category: 'DOCUMENT', mimeType: 'text/plain' },
            content: {
              mimeType: 'text/plain',
              text: doc.contentText,
            },
          },
        };
      }),
    });

    const rejected = result.results?.rejected ?? [];
    if (rejected.length > 0) {
      console.warn('[RecallTwin] Teamwork Graph rejected objects', {
        rejectedCount: rejected.length,
        sampleIds: rejected.slice(0, 3).map((r) => r.key ?? 'unknown'),
      });
    }
    const accepted = result.results?.accepted?.length ?? 0;
    const allAccepted = Boolean(result.success) && rejected.length === 0;
    const syncHealth: TwgSyncHealth = allAccepted
      ? 'SYNCED'
      : accepted > 0
        ? 'PARTIAL'
        : 'FAILED';
    const message = allAccepted
      ? `Synced ${accepted} lot lineage records to Teamwork Graph.`
      : accepted > 0
        ? `Partial Teamwork Graph sync: ${accepted} accepted, ${rejected.length} rejected.`
        : `Teamwork Graph sync failed: ${accepted} accepted, ${rejected.length} rejected.`;
    if (safeProject) {
      await writeProjectTwgStatus(safeProject, {
        connected: true,
        syncHealth,
        lastSyncSummary: `${now} | ${message}`,
        updatedAt: now,
        connectionEpoch,
      });
    }
    return { synced: allAccepted, accepted, rejected: rejected.length, syncHealth, message };
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Teamwork Graph connector request failed';
    const message = `Teamwork Graph sync failed: ${msg}`;
    if (safeProject) {
      try {
        await writeProjectTwgStatus(safeProject, {
          connected: true,
          syncHealth: 'FAILED',
          lastSyncSummary: `${now} | ${message}`,
          updatedAt: now,
          connectionEpoch,
        });
      } catch {
        // Non-fatal diagnostic cache failure.
      }
    }
    return { synced: false, accepted: 0, rejected: batch.length, syncHealth: 'FAILED', message };
  }
}

export async function deleteLotObjectsFromTeamworkGraph(lotIds: string[]): Promise<boolean> {
  const connectionId = await kvs.get<string>(CONNECTION_KVS_KEY);
  if (!connectionId || lotIds.length === 0) {
    return false;
  }
  const externalIds = lotIds.slice(0, MAX_CONNECTOR_BATCH).map((id) => `recalltwin-${id}`);
  try {
    const res = await graph.deleteObjectsByExternalId({
      connectionId,
      objectType: 'atlassian:document',
      externalIds,
    });
    return Boolean(res.success);
  } catch {
    return false;
  }
}

export async function handleConnectionChange(request: ConnectionChangeRequest): Promise<{ success: boolean }> {
  if (!request?.connectionId) {
    return { success: false };
  }
  if (request.action === 'DELETED') {
    await kvs.delete(CONNECTION_KVS_KEY);
    await kvs.delete(SYNC_STATUS_KVS_KEY);
    await kvs.delete(CONNECTION_EPOCH_KVS_KEY);
    return { success: true };
  }
  await kvs.set(CONNECTION_KVS_KEY, request.connectionId);
  await kvs.set(CONNECTION_EPOCH_KVS_KEY, randomUUID());
  return { success: true };
}
