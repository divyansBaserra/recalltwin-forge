import api, { route } from '@forge/api';
import { BlastRadiusResult, ComponentLot, PrecisionRecallTelemetry } from '../domain/types';
import { assertJiraIssueKey, assertNonEmptyText } from '../domain/validation';

export interface CreatedJiraIssue {
  key: string;
  id: string;
  url: string;
}

export interface PublishedConfluencePage {
  id: string;
  title: string;
  url: string;
}

export async function createCapaJiraIssue(
  projectKey: string,
  summary: string,
  descriptionText: string,
  assigneeAccountId?: string,
): Promise<CreatedJiraIssue | null> {
  const safeProject = assertNonEmptyText(projectKey, 'projectKey', 20);
  const safeSummary = assertNonEmptyText(summary, 'summary', 200);
  const safeDesc = assertNonEmptyText(descriptionText, 'descriptionText', 1800);

  const typesRes = await api.asUser().requestJira(route`/rest/api/3/issue/createmeta/${safeProject}/issuetypes`);
  let issueTypeName = 'Task';
  if (typesRes.ok) {
    const meta = (await typesRes.json()) as {
      issueTypes?: Array<{ name?: string; subtask?: boolean; hierarchyLevel?: number }>;
      values?: Array<{ name?: string; subtask?: boolean; hierarchyLevel?: number }>;
    };
    const candidates = Array.isArray(meta.issueTypes)
      ? meta.issueTypes
      : Array.isArray(meta.values)
        ? meta.values
        : [];
    const taskType = candidates.find(
      (t) =>
        !t.subtask &&
        t.hierarchyLevel !== -1 &&
        t.hierarchyLevel !== 1 &&
        typeof t.name === 'string' &&
        t.name.trim().toLowerCase() === 'task',
    );
    if (taskType?.name) {
      issueTypeName = taskType.name.trim();
    }
  }

  const descriptionParagraphs = safeDesc
    .split(/\r?\n+/)
    .map((line) => line.trim())
    .filter(Boolean)
    .map((line) => ({ type: 'paragraph', content: [{ type: 'text', text: line }] }));

  const body = {
    fields: {
      project: { key: safeProject },
      summary: safeSummary,
      issuetype: { name: issueTypeName },
      ...(assigneeAccountId ? { assignee: { accountId: assigneeAccountId } } : {}),
      description: {
        type: 'doc',
        version: 1,
        content: descriptionParagraphs.length > 0
          ? descriptionParagraphs
          : [{ type: 'paragraph', content: [{ type: 'text', text: safeDesc }] }],
      },
    },
  };

  const res = await api.asUser().requestJira(route`/rest/api/3/issue`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });

  if (!res.ok) {
    return null;
  }
  const created = (await res.json()) as { id: string; key: string };
  return { id: created.id, key: created.key, url: `/browse/${created.key}` };
}

export async function fetchJiraIssueSummary(
  issueKey: string,
): Promise<{ key: string; summary: string; status: string; url: string; projectKey?: string } | null> {
  const safeKey = assertJiraIssueKey(issueKey);
  const res = await api
    .asUser()
    .requestJira(route`/rest/api/3/issue/${safeKey}?fields=summary,status,project`);
  if (!res.ok) {
    return null;
  }
  const data = (await res.json()) as {
    key?: string;
    fields?: { summary?: string; status?: { name?: string }; project?: { key?: unknown } };
  };
  const key = data.key ?? safeKey;
  const rawProj = data.fields?.project?.key;
  return {
    key,
    summary: data.fields?.summary ?? `Linked issue ${key}`,
    status: data.fields?.status?.name ?? 'IN_PROGRESS',
    url: `/browse/${key}`,
    projectKey: typeof rawProj === 'string' && rawProj.trim() ? rawProj.trim().toUpperCase() : undefined,
  };
}

export interface ScannedJiraIssue {
  key: string;
  summary: string;
  status: string;
  assigneeName: string;
  matchedLotCode?: string;
}

export async function scanProjectJiraIssues(
  projectKey: string,
  knownLots: Array<{ lotCode: string; partNumber: string }>,
): Promise<ScannedJiraIssue[]> {
  const safeProject = projectKey.replace(/[^A-Za-z0-9_]/g, '').slice(0, 20);
  if (!safeProject) {
    return [];
  }
  const jql = `project = "${safeProject}" ORDER BY updated DESC`;
  const res = await api
    .asUser()
    .requestJira(route`/rest/api/3/search/jql?jql=${jql}&maxResults=25&fields=summary,status,assignee`);
  if (!res.ok) {
    return [];
  }
  const body = (await res.json()) as {
    issues?: Array<{
      key?: string;
      fields?: {
        summary?: string;
        status?: { name?: string };
        assignee?: { displayName?: string } | null;
      };
    }>;
  };
  return (body.issues ?? [])
    .filter((i): i is { key: string; fields?: { summary?: string; status?: { name?: string }; assignee?: { displayName?: string } | null } } => Boolean(i.key))
    .slice(0, 25)
    .map((issue) => {
      const summary = issue.fields?.summary ?? issue.key;
      const upper = summary.toUpperCase();
      const match = knownLots.find(
        (l) => upper.includes(l.lotCode.toUpperCase()) || upper.includes(l.partNumber.toUpperCase()),
      );
      return {
        key: issue.key,
        summary,
        status: issue.fields?.status?.name ?? 'TO_DO',
        assigneeName: issue.fields?.assignee?.displayName ?? 'Unassigned',
        matchedLotCode: match?.lotCode,
      };
    });
}

export async function assignJiraIssue(issueKey: string, accountId: string): Promise<boolean> {
  const safeKey = assertJiraIssueKey(issueKey);
  const safeAccount = assertNonEmptyText(accountId, 'accountId', 128);
  const res = await api.asUser().requestJira(route`/rest/api/3/issue/${safeKey}/assignee`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ accountId: safeAccount }),
  });
  return res.ok;
}

export async function postClearanceComment(issueKey: string, commentText: string): Promise<boolean> {
  try {
    const safeKey = assertJiraIssueKey(issueKey);
    const safeText = assertNonEmptyText(commentText, 'commentText', 1800);
    const res = await api.asUser().requestJira(route`/rest/api/3/issue/${safeKey}/comment`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        body: {
          type: 'doc',
          version: 1,
          content: [{ type: 'paragraph', content: [{ type: 'text', text: safeText }] }],
        },
      }),
    });
    return res.ok;
  } catch {
    return false;
  }
}

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function formatConfluenceEnum(val: string): string {
  const LABELS: Record<string, string> = {
    PCI_DSS_4_0: 'PCI-DSS 4.0',
    SOC2_TYPE_II: 'SOC 2 Type II',
    ISO_27001: 'ISO 27001',
    FDA_21_CFR_820: 'FDA 21 CFR 820 (MedTech)',
    ISO_26262: 'ISO 26262 (Automotive)',
    AS9100: 'AS9100 (Aerospace)',
    CLASS_I: 'SEV-1 (Critical)',
    CLASS_II: 'SEV-2 (High)',
    CLASS_III: 'SEV-3 (Moderate)',
    QUARANTINED: 'On Hold',
    AT_RISK: 'At Risk',
    CLEARED: 'Cleared',
    IMMEDIATE_QUARANTINE_AND_8D_CAPA: 'Block Release and Start Rollback',
    ENGINEERING_HOLD_AND_SUPPLIER_AUDIT: 'Place Hold and Audit Dependency',
    MONITOR_WITH_CONFLUENCE_TRACE: 'Monitor and Log in Confluence',
  };
  return LABELS[val] ?? val.replace(/_/g, ' ');
}

export function buildDossierStorageHtml(
  lot: ComponentLot,
  blast: BlastRadiusResult,
  telemetry?: PrecisionRecallTelemetry,
): string {
  const asmRows = blast.affectedAssemblies
    .map(
      (a) =>
        `<tr><td>${escapeHtml(a.name)}</td><td>${escapeHtml(formatConfluenceEnum(a.regulatedStandard))}</td><td>$${a.slaPenaltyPerDayUsd.toLocaleString()}/day</td></tr>`,
    )
    .join('');

  const fmeaSection = telemetry
    ? [
        `<h2>Risk Priority &amp; Rollback Readiness</h2>`,
        `<table><thead><tr><th>Severity (S)</th><th>Occurrence (O)</th><th>Detection (D)</th><th>RPN</th><th>Single-Registry Risk</th><th>Rollback Buffer</th><th>Checklist Readiness</th></tr></thead>` +
          `<tbody><tr><td>${telemetry.fmea.severityScore}/10</td><td>${telemetry.fmea.occurrenceScore}/10</td><td>${telemetry.fmea.detectionScore}/10</td>` +
          `<td><strong>${telemetry.fmea.rpn}</strong></td><td>${telemetry.fmea.spofRiskPct}%</td><td>${telemetry.fmea.bufferHours} hrs</td><td>${telemetry.readinessPct}%</td></tr></tbody></table>`,
      ].join('')
    : '';

  return [
    `<h1>8D Incident &amp; Dependency Containment Report: ${escapeHtml(lot.lotCode)}</h1>`,
    `<p><strong>Severity Classification:</strong> ${escapeHtml(formatConfluenceEnum(blast.fdaRecallClass))} | <strong>Action Priority:</strong> ${escapeHtml(blast.actionPriority)} | <strong>Exposure Index:</strong> ${blast.rippleIndex}</p>`,
    `<p><strong>D2 Issue Definition:</strong> ${escapeHtml(lot.partNumber)} - ${escapeHtml(lot.partName)} | <strong>Release State:</strong> ${escapeHtml(formatConfluenceEnum(lot.status))} | <strong>Deployments Affected:</strong> ${blast.unitsAtRisk.toLocaleString()}</p>`,
    `<p><strong>D3 Immediate Containment:</strong> ${escapeHtml(formatConfluenceEnum(blast.recommendedAction))} | <strong>Severity Score:</strong> ${blast.containmentRiskScore}/100 | <strong>Est. SLA Exposure:</strong> $${blast.estimatedRecallCostUsd.toLocaleString()}</p>`,
    fmeaSection,
    `<p><strong>D4-D5 Root Cause &amp; Rollback Plan:</strong> Pin verified fallback artifacts from the internal mirror, revoke compromised package tags, and enforce release hold checks in CI/CD.</p>`,
    `<p><strong>D6-D7 Verification &amp; Prevention:</strong> Confirm workflow release gate blocks in Jira and update dependency scanning rules and service runbooks in Confluence.</p>`,
    `<h2>D8 Affected Production Services</h2>`,
    `<table><thead><tr><th>Service</th><th>Compliance Standard</th><th>Daily SLA Penalty</th></tr></thead><tbody>${asmRows}</tbody></table>`,
  ].join('');
}

export async function publishConfluenceDossier(
  lot: ComponentLot,
  blast: BlastRadiusResult,
  preferredSpaceKey?: string,
  telemetry?: PrecisionRecallTelemetry,
): Promise<{
  published: boolean;
  page?: PublishedConfluencePage;
  errorReason?: string;
  fallbackMarkdown: string;
}> {
  const fallbackMarkdown = [
    `# 8D CAPA Containment Report: ${lot.lotCode}`,
    `- Regulatory Basis: FDA 21 CFR 820.100 (${formatConfluenceEnum(blast.fdaRecallClass)}) | AIAG-VDA AP: ${blast.actionPriority} | Exposure Index: ${blast.rippleIndex}`,
    `- D2 Problem: ${lot.partNumber} (${lot.partName}) | Disposition: ${formatConfluenceEnum(lot.status)}`,
    `- D3 Containment: ${formatConfluenceEnum(blast.recommendedAction)} | Severity Score: ${blast.containmentRiskScore}/100`,
    `- Units at Risk: ${blast.unitsAtRisk} | Daily Downtime SLA: $${blast.dailySlaExposureUsd}`,
    ...(telemetry
      ? [
          `- AIAG-VDA FMEA: RPN ${telemetry.fmea.rpn} (S${telemetry.fmea.severityScore}/O${telemetry.fmea.occurrenceScore}/D${telemetry.fmea.detectionScore}) | Single-Supplier Risk ${telemetry.fmea.spofRiskPct}% | Buffer ${telemetry.fmea.bufferHours}h | Readiness ${telemetry.readinessPct}%`,
        ]
      : []),
  ].join('\n');

  try {
    const cleanSpace = preferredSpaceKey?.trim().replace(/[^A-Za-z0-9_~-]/g, '').slice(0, 32);
    const spacesRes = await api
      .asUser()
      .requestConfluence(
        cleanSpace
          ? route`/wiki/api/v2/spaces?keys=${cleanSpace}&limit=5`
          : route`/wiki/api/v2/spaces?limit=10`,
      );
    if (!spacesRes.ok) {
      return {
        published: false,
        errorReason: `Confluence spaces lookup failed (HTTP ${spacesRes.status})`,
        fallbackMarkdown,
      };
    }
    const spacesData = (await spacesRes.json()) as { results?: Array<{ id: string; key: string; name: string }> };
    const spaces = spacesData.results ?? [];
    const targetSpace = cleanSpace
      ? spaces.find((s) => s.key.toUpperCase() === cleanSpace.toUpperCase())
      : spaces[0];
    if (!targetSpace) {
      return {
        published: false,
        errorReason: cleanSpace ? `Confluence space ${cleanSpace} not found` : 'No accessible Confluence space found',
        fallbackMarkdown,
      };
    }

    const stamp = new Date().toISOString().slice(0, 19).replace('T', ' ');
    const title = `8D Incident Report - ${lot.lotCode} (${stamp}Z)`;
    const createRes = await api.asUser().requestConfluence(route`/wiki/api/v2/pages`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        spaceId: targetSpace.id,
        status: 'current',
        title,
        body: { representation: 'storage', value: buildDossierStorageHtml(lot, blast, telemetry) },
      }),
    });
    if (!createRes.ok) {
      return {
        published: false,
        errorReason: `Confluence page creation failed (HTTP ${createRes.status})`,
        fallbackMarkdown,
      };
    }
    const pageData = (await createRes.json()) as { id: string; title: string; _links?: { webui?: string } };
    return {
      published: true,
      page: {
        id: pageData.id,
        title: pageData.title,
        url: pageData._links?.webui ? `/wiki${pageData._links.webui}` : `/wiki/spaces/${targetSpace.key}`,
      },
      fallbackMarkdown,
    };
  } catch (err) {
    return {
      published: false,
      errorReason: err instanceof Error ? err.message : 'Confluence request error',
      fallbackMarkdown,
    };
  }
}

export type JiraPermissionName = 'EDIT_ISSUES' | 'ADMINISTER_PROJECTS' | 'CREATE_ISSUES' | 'ASSIGN_ISSUES';

/**
 * Verifies the calling user holds required Jira permissions via asUser().
 * Rejects unscoped checks without a target project or issue key.
 */
export async function checkUserJiraPermission(
  permission: JiraPermissionName,
  projectKey?: string,
  issueKey?: string,
): Promise<boolean> {
  try {
    const cleanIssue = issueKey ? assertJiraIssueKey(issueKey.trim().toUpperCase()) : '';
    const cleanProject = projectKey?.trim().toUpperCase().replace(/[^A-Z0-9_]/g, '').slice(0, 20) ?? '';
    if (!cleanProject && !cleanIssue) {
      return false;
    }
    const res = cleanIssue
      ? await api
          .asUser()
          .requestJira(route`/rest/api/3/mypermissions?permissions=${permission}&issueKey=${cleanIssue}`)
      : await api
          .asUser()
          .requestJira(route`/rest/api/3/mypermissions?permissions=${permission}&projectKey=${cleanProject}`);
    if (!res.ok) {
      return false;
    }
    const body = (await res.json()) as {
      permissions?: Record<string, { havePermission?: boolean }>;
    };
    return Boolean(body.permissions?.[permission]?.havePermission);
  } catch {
    return false;
  }
}

export type JiraProjectStyle = 'team-managed' | 'company-managed' | 'unknown';

function resolveJiraProjectStyle(raw: unknown): JiraProjectStyle {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return 'unknown';
  }
  const obj = raw as { style?: unknown; simplified?: unknown };
  if (obj.style === 'next-gen' || obj.simplified === true) {
    return 'team-managed';
  }
  if (obj.style === 'classic' || (obj.simplified === false && typeof obj.style === 'string')) {
    return 'company-managed';
  }
  return 'unknown';
}

/**
 * Inspects Jira project status & workflow readiness for administrator guidance.
 */
export async function inspectJiraWorkflowReadiness(
  projectKey?: string,
): Promise<{ projectAccessible: boolean; statusCount: number; projectStyle: JiraProjectStyle }> {
  const cleanProject = projectKey?.trim().toUpperCase().replace(/[^A-Z0-9_]/g, '').slice(0, 20);
  if (!cleanProject || cleanProject === 'GLOBAL') {
    return { projectAccessible: false, statusCount: 0, projectStyle: 'unknown' };
  }
  try {
    const [statusesRes, projectRes] = await Promise.all([
      api.asUser().requestJira(route`/rest/api/3/project/${cleanProject}/statuses`),
      api.asUser().requestJira(route`/rest/api/3/project/${cleanProject}`).catch(() => null),
    ]);
    let projectStyle: JiraProjectStyle = 'unknown';
    if (projectRes?.ok) {
      const projectBody = await projectRes.json().catch(() => null);
      projectStyle = resolveJiraProjectStyle(projectBody);
    }
    if (!statusesRes.ok) {
      return { projectAccessible: false, statusCount: 0, projectStyle };
    }
    const body = (await statusesRes.json()) as Array<{ statuses?: unknown[] }>;
    const count = Array.isArray(body)
      ? body.reduce((acc, row) => acc + (Array.isArray(row.statuses) ? row.statuses.length : 0), 0)
      : 0;
    return { projectAccessible: true, statusCount: count, projectStyle };
  } catch {
    return { projectAccessible: false, statusCount: 0, projectStyle: 'unknown' };
  }
}
