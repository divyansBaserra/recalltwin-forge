import api, { route } from '@forge/api';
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

const CONNECTION_KVS_KEY = 'twg:activeConnectionId';
const SYNC_STATUS_KVS_KEY = 'twg:lastSyncSummary';
const MAX_CONNECTOR_BATCH = 100;
const MAX_TEAMS_SCAN = 6;
const MAX_TEAM_MEMBERS = 12;

export interface TwgContextSnapshot {
  source: 'TEAMWORK_GRAPH' | 'JIRA_FALLBACK';
  userTeams: Array<{ id: string; displayName: string }>;
  userGoalsCount: number;
  assignedWorkItemsCount: number;
  rankedSmes: RankedSme[];
  connectorConnected: boolean;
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

async function fetchFallbackJiraCandidates(projectKey?: string): Promise<SmeCandidate[]> {
  try {
    const endpoint = projectKey
      ? route`/rest/api/3/user/assignable/search?project=${projectKey}&maxResults=10`
      : route`/rest/api/3/users/search?maxResults=10`;
    const [usersRes, issuesRes] = await Promise.all([
      api.asUser().requestJira(endpoint),
      api.asUser().requestJira(
        route`/rest/api/3/search/jql?jql=${projectKey ? `project = "${projectKey.replace(/[^A-Za-z0-9_]/g, '')}" AND statusCategory != Done` : 'statusCategory != Done'}&maxResults=50&fields=assignee`,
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
        teamName: projectKey ? `${projectKey} Quality Ops` : 'Atlassian Site Team',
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
): Promise<TwgContextSnapshot> {
  const cleanAccount = accountId.trim();
  const activeConnection = (await kvs.get<string>(CONNECTION_KVS_KEY)) ?? null;
  const lastSyncSummary = (await kvs.get<string>(SYNC_STATUS_KVS_KEY)) ?? null;
  if (!cleanAccount || cleanAccount === 'unknown-user') {
    const fallback = await fetchFallbackJiraCandidates(projectKey);
    return {
      source: 'JIRA_FALLBACK',
      userTeams: [],
      userGoalsCount: 0,
      assignedWorkItemsCount: 0,
      rankedSmes: rankUnloadedSme(fallback),
      connectorConnected: Boolean(activeConnection),
      lastSyncSummary,
      diagnosticNote: 'Authenticated accountId missing; using Jira project fallback candidates.',
    };
  }
  const userAri = `ari:cloud:identity::user/${cleanAccount}`;
  const twgResult = await queryTwg(USER_CONTEXT_QUERY, { userId: userAri, first: 25 });
  const data = twgResult.data;

  if (!data) {
    const fallback = await fetchFallbackJiraCandidates(projectKey);
    return {
      source: 'JIRA_FALLBACK',
      userTeams: [],
      userGoalsCount: 0,
      assignedWorkItemsCount: 0,
      rankedSmes: rankUnloadedSme(fallback),
      connectorConnected: Boolean(activeConnection),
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

  const finalCandidates = candidates.length > 0 ? candidates : await fetchFallbackJiraCandidates(projectKey);
  return {
    source: 'TEAMWORK_GRAPH',
    userTeams,
    userGoalsCount: data.atlassianUserGoalsAndProjects?.edges?.length ?? 0,
    assignedWorkItemsCount: data.atlassianUserAssignedJiraWorkItems?.edges?.length ?? 0,
    rankedSmes: rankUnloadedSme(finalCandidates),
    connectorConnected: Boolean(activeConnection),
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

export async function syncLotsToTeamworkGraph(
  lots: ComponentLot[],
  context?: TwgSyncContext,
): Promise<{
  synced: boolean;
  accepted: number;
  rejected: number;
  message: string;
}> {
  const connectionId = await kvs.get<string>(CONNECTION_KVS_KEY);
  if (!connectionId) {
    return {
      synced: false,
      accepted: 0,
      rejected: 0,
      message: 'Teamwork Graph connector not yet connected in Atlassian Administration -> Connected apps.',
    };
  }

  const now = new Date().toISOString();
  const batch = lots.slice(0, MAX_CONNECTOR_BATCH);
  if (batch.length === 0) {
    return { synced: true, accepted: 0, rejected: 0, message: 'No component lots available to sync.' };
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
          permissions: [{ accessControls: [{ principals: [{ type: 'EVERYONE' }] }] }],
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
    const message =
      result.success && rejected.length === 0
        ? `Synced ${accepted} lot lineage records to Teamwork Graph.`
        : `Partial Teamwork Graph sync: ${accepted} accepted, ${rejected.length} rejected.`;
    await kvs.set(SYNC_STATUS_KVS_KEY, `${now} | ${message}`);
    return { synced: result.success && rejected.length === 0, accepted, rejected: rejected.length, message };
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Teamwork Graph connector request failed';
    const message = `Teamwork Graph sync skipped: ${msg}`;
    try {
      await kvs.set(SYNC_STATUS_KVS_KEY, `${now} | ${message}`);
    } catch {
      // Non-fatal diagnostic cache failure.
    }
    return { synced: false, accepted: 0, rejected: batch.length, message };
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
    return { success: true };
  }
  await kvs.set(CONNECTION_KVS_KEY, request.connectionId);
  await kvs.set(SYNC_STATUS_KVS_KEY, `${new Date().toISOString()} | Connection ${request.action}`);
  return { success: true };
}
