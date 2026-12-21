#!/usr/bin/env node
/**
 * One-time in-place Jira cleanup for KAN-1 through KAN-12.
 *
 * Defaults to --dry-run (read-only). Pass --apply with JIRA_EMAIL and JIRA_API_TOKEN
 * to update issue fields via PUT /rest/api/3/issue/{issueKey} and transition statuses
 * without deleting or recreating any issue (preserving original Created dates and links).
 */

import { realpathSync } from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const DEFAULT_BASE_URL = 'https://ghytlouvy.atlassian.net';
const PROJECT_KEY = 'KAN';
const TARGET_ASSIGNEE_QUERY = 'divyans_baserra';
const REQUIRED_PERMISSIONS = ['BROWSE_PROJECTS', 'EDIT_ISSUES', 'ASSIGN_ISSUES', 'TRANSITION_ISSUES'];

/**
 * Ordered so parent Epics become Epics before Stories/Tasks reference them via parent.key.
 * KAN-9 is explicitly locked as Task so existing RecallTwin links stay intact.
 */
const TICKET_UPDATES = [
  {
    key: 'KAN-1',
    issueType: 'Epic',
    parentKey: null,
    summary: 'Release v2.4 Dependency & SBOM Gate',
    status: 'In Progress',
    priority: 'High',
    assignee: 'divyans_baserra',
    description: [
      'Package: Express 4.18.2, Lodash 4.17.21',
      'Current status: Express 4.18.2 is on manual hold; Lodash 4.17.21 is ready.',
      'Next action: Clear open dependency review tasks before shipping v2.4.',
    ],
  },
  {
    key: 'KAN-2',
    issueType: 'Epic',
    parentKey: null,
    summary: 'RecallTwin Security Policy Setup',
    status: 'To Do',
    priority: 'Medium',
    assignee: 'divyans_baserra',
    description: [
      'Package: N/A',
      'Current status: Project gate runs in warn-only mode across tracked packages.',
      'Next action: Complete CI/CD upload setup and decide when to enforce blocking.',
    ],
  },
  {
    key: 'KAN-3',
    issueType: 'Story',
    parentKey: 'KAN-1',
    summary: 'Unblock Express 4.18.2 release hold',
    status: 'In Progress',
    priority: 'High',
    assignee: 'divyans_baserra',
    description: [
      'Package: Express 4.18.2',
      'Current status: Manual hold is active while upgrade options are reviewed.',
      'Next action: Finish advisory review, pick a safe version, and lift the hold.',
    ],
  },
  {
    key: 'KAN-4',
    issueType: 'Task',
    parentKey: 'KAN-1',
    summary: 'Audit Express 4.18.2 changelog and advisories',
    status: 'Done',
    priority: 'High',
    assignee: 'divyans_baserra',
    description: [
      'Package: Express 4.18.2',
      'Current status: Changelog and breaking-change review completed for v4.x upgrade paths.',
      'Next action: No remaining work; findings feed into the version selection task.',
    ],
  },
  {
    key: 'KAN-5',
    issueType: 'Task',
    parentKey: 'KAN-1',
    summary: 'Verify Lodash 4.17.21 shared service impact',
    status: 'In Review',
    priority: 'Medium',
    assignee: 'divyans_baserra',
    description: [
      'Package: Lodash 4.17.21',
      'Current status: Package is marked ready with zero active vulnerabilities recorded.',
      'Next action: Confirm downstream service consumers sign off on shared dependency.',
    ],
  },
  {
    key: 'KAN-6',
    issueType: 'Story',
    parentKey: 'KAN-2',
    summary: 'Switch project gate from warn-only to block',
    status: 'To Do',
    priority: 'Medium',
    assignee: 'divyans_baserra',
    description: [
      'Package: N/A',
      'Current status: Gate mode is set to Warn only (High/Critical findings do not block).',
      'Next action: Enable Block releases in Security & policy once CI uploads stabilize.',
    ],
  },
  {
    key: 'KAN-7',
    issueType: 'Task',
    parentKey: 'KAN-2',
    summary: 'Connect CI/CD webhook for auto SBOM upload',
    status: 'Done',
    priority: 'Medium',
    assignee: 'divyans_baserra',
    description: [
      'Package: N/A',
      'Current status: Webhook endpoint and secret token verification are active for KAN.',
      'Next action: Monitor automated CycloneDX uploads on release branch builds.',
    ],
  },
  {
    key: 'KAN-8',
    issueType: 'Task',
    parentKey: 'KAN-2',
    summary: 'Document CycloneDX SBOM import format',
    status: 'In Progress',
    priority: 'Low',
    assignee: 'divyans_baserra',
    description: [
      'Package: N/A',
      'Current status: Supported CycloneDX 1.4-1.6 JSON fields are verified.',
      'Next action: Publish short team notes on required bom-ref and purl fields.',
    ],
  },
  {
    key: 'KAN-9',
    issueType: 'Task',
    parentKey: 'KAN-1',
    summary: 'Release gate check for Express 4.18.2',
    status: 'In Review',
    priority: 'High',
    assignee: 'divyans_baserra',
    description: [
      'Package: Express 4.18.2',
      'Current status: Linked to RecallTwin release hold; Jira issue panel shows Blocked.',
      'Next action: Keep gate open until Express hold is resolved and verified.',
    ],
  },
  {
    key: 'KAN-10',
    issueType: 'Task',
    parentKey: 'KAN-1',
    summary: 'Review hold on Express 4.18.2',
    status: 'To Do',
    priority: 'High',
    assignee: 'divyans_baserra',
    description: [
      'Package: Express 4.18.2',
      'Current status: Package remains on hold across downstream service releases.',
      'Next action: Review active hold scope and confirm sign-off criteria.',
      'Traceability: Release ID: CDX-EXPRESS-D628327CF1AB',
    ],
  },
  {
    key: 'KAN-11',
    issueType: 'Task',
    parentKey: 'KAN-1',
    summary: 'Audit Express 4.18.2 security advisories',
    status: 'To Do',
    priority: 'Medium',
    assignee: 'divyans_baserra',
    description: [
      'Package: Express 4.18.2',
      'Current status: Package requires advisory and upstream source trust verification.',
      'Next action: Check CVEs and record applicability decisions in Security & policy.',
      'Traceability: Release ID: CDX-EXPRESS-D628327CF1AB · Source: CycloneDX SBOM Import',
    ],
  },
  {
    key: 'KAN-12',
    issueType: 'Task',
    parentKey: 'KAN-1',
    summary: 'Pick safe version for Express 4.18.2',
    status: 'To Do',
    priority: 'Medium',
    assignee: 'divyans_baserra',
    description: [
      'Package: Express 4.18.2',
      'Current status: Waiting on advisory audit to select replacement version.',
      'Next action: Choose a cleared Express release and update the CycloneDX SBOM.',
      'Traceability: Release ID: CDX-EXPRESS-D628327CF1AB · Services: recalltwin-wave76-e2e',
    ],
  },
];

function extractAdfText(node) {
  if (!node || typeof node !== 'object') return '';
  if (node.type === 'text') return String(node.text || '');
  if (node.type === 'hardBreak') return '\n';
  if (!Array.isArray(node.content)) return '';
  const inner = node.content.map(extractAdfText).join('');
  return node.type === 'paragraph' || node.type === 'heading' || node.type === 'listItem'
    ? `${inner}\n`
    : inner;
}

function formatAdfSummaryLines(doc) {
  const raw = extractAdfText(doc).trim();
  return raw ? raw.split(/\r?\n/).map((line) => line.trim()).filter(Boolean) : ['<empty>'];
}

function toAdfDoc(lines) {
  return {
    type: 'doc',
    version: 1,
    content: lines.map((text) => ({
      type: 'paragraph',
      content: [{ type: 'text', text }],
    })),
  };
}

function normalizeBaseUrl(rawUrl) {
  const url = new URL(rawUrl || DEFAULT_BASE_URL);
  if (url.protocol !== 'https:') {
    throw new Error(`JIRA_BASE_URL must use https: (got ${url.protocol})`);
  }
  return url.toString().replace(/\/+$/, '');
}

async function jiraRequest(baseUrl, authHeader, reqPath, init = {}) {
  const method = String(init.method || 'GET').toUpperCase();
  if (method === 'DELETE' || (method === 'POST' && !/^\/rest\/api\/3\/issue\/[A-Z]+-\d+\/transitions$/.test(reqPath))) {
    throw new Error(`Safety guard blocked disallowed Jira operation: ${method} ${reqPath}`);
  }
  if (!['GET', 'PUT', 'POST'].includes(method)) {
    throw new Error(`Safety guard blocked unsupported HTTP method: ${method}`);
  }

  const res = await fetch(`${baseUrl}${reqPath}`, {
    ...init,
    method,
    headers: {
      Accept: 'application/json',
      Authorization: authHeader,
      ...(init.body ? { 'Content-Type': 'application/json' } : {}),
      ...(init.headers || {}),
    },
  });
  const text = await res.text();
  let json = null;
  if (text) {
    try {
      json = JSON.parse(text);
    } catch {
      json = { rawText: text };
    }
  }
  if (!res.ok) {
    const errMsg = json?.errorMessages?.join('; ') || JSON.stringify(json?.errors || json || text);
    throw new Error(`${method} ${reqPath} -> HTTP ${res.status}: ${errMsg}`);
  }
  return json;
}

function extractIds(items, key = 'id') {
  return Array.isArray(items) ? items.map((x) => String(x?.[key] || '')).filter(Boolean) : [];
}

function captureHistorySnapshot(issue) {
  const commentsArr = issue?.fields?.comment?.comments;
  const commentsTotal = Number(issue?.fields?.comment?.total ?? 0);
  const worklogsArr = issue?.fields?.worklog?.worklogs;
  const worklogsTotal = Number(issue?.fields?.worklog?.total ?? 0);
  const changelogHistories = issue?.changelog?.histories;
  const changelogTotal = Number(issue?.changelog?.total ?? 0);

  return {
    id: String(issue?.id || ''),
    key: String(issue?.key || ''),
    created: String(issue?.fields?.created || ''),
    comments: commentsTotal,
    commentIds: Array.isArray(commentsArr) && commentsArr.length === commentsTotal ? extractIds(commentsArr) : null,
    worklogs: worklogsTotal,
    worklogIds: Array.isArray(worklogsArr) && worklogsArr.length === worklogsTotal ? extractIds(worklogsArr) : null,
    attachments: Array.isArray(issue?.fields?.attachment) ? issue.fields.attachment.length : 0,
    attachmentIds: extractIds(issue?.fields?.attachment),
    issuelinks: Array.isArray(issue?.fields?.issuelinks) ? issue.fields.issuelinks.length : 0,
    issuelinkIds: extractIds(issue?.fields?.issuelinks),
    changelogTotal,
    changelogIds: Array.isArray(changelogHistories) && changelogHistories.length === changelogTotal ? extractIds(changelogHistories) : null,
  };
}

function assertAllPreviousIdsPresent(key, label, beforeIds, afterIds) {
  if (!beforeIds || !afterIds) return;
  const afterSet = new Set(afterIds);
  const missing = beforeIds.filter((id) => !afterSet.has(id));
  if (missing.length > 0) {
    throw new Error(`${key}: Pre-existing ${label} entry missing after update (${missing.join(', ')})`);
  }
}

function assertHistoryPreserved(key, before, after) {
  if (after.id !== before.id) {
    throw new Error(`${key}: Issue ID changed unexpectedly (${before.id} -> ${after.id})`);
  }
  if (after.key !== before.key) {
    throw new Error(`${key}: Issue key changed unexpectedly (${before.key} -> ${after.key})`);
  }
  if (after.created !== before.created) {
    throw new Error(`${key}: Created timestamp changed unexpectedly (${before.created} -> ${after.created})`);
  }
  if (after.comments < before.comments || after.worklogs < before.worklogs || after.attachments < before.attachments || after.issuelinks < before.issuelinks) {
    throw new Error(`${key}: Existing comments, worklogs, attachments, or issuelinks decreased`);
  }
  assertAllPreviousIdsPresent(key, 'comment', before.commentIds, after.commentIds);
  assertAllPreviousIdsPresent(key, 'worklog', before.worklogIds, after.worklogIds);
  assertAllPreviousIdsPresent(key, 'attachment', before.attachmentIds, after.attachmentIds);
  assertAllPreviousIdsPresent(key, 'issuelink', before.issuelinkIds, after.issuelinkIds);
  // Jira legitimately appends new changelog entries for our PUT/transition; only shrinkage or lost prior entries is invalid.
  if (after.changelogTotal < before.changelogTotal) {
    throw new Error(`${key}: Changelog history count decreased (${before.changelogTotal} -> ${after.changelogTotal})`);
  }
  assertAllPreviousIdsPresent(key, 'changelog', before.changelogIds, after.changelogIds);
}

function assertPlanInvariants() {
  const kan9 = TICKET_UPDATES.find((t) => t.key === 'KAN-9');
  if (!kan9 || kan9.issueType !== 'Task') {
    throw new Error('Safety guard failed: KAN-9 must remain a Task.');
  }
  const kan12 = TICKET_UPDATES.find((t) => t.key === 'KAN-12');
  if (!kan12 || kan12.assignee !== 'divyans_baserra') {
    throw new Error('Safety guard failed: KAN-12 must retain assignee divyans_baserra.');
  }
  for (const key of ['KAN-10', 'KAN-11', 'KAN-12']) {
    const item = TICKET_UPDATES.find((t) => t.key === key);
    if (!item || !item.description.some((line) => line.includes('Release ID: CDX-EXPRESS-D628327CF1AB'))) {
      throw new Error(`Safety guard failed: ${key} must preserve Release ID CDX-EXPRESS-D628327CF1AB traceability footer.`);
    }
  }
  if (TICKET_UPDATES.length !== 12) {
    throw new Error(`Safety guard failed: expected 12 tickets, got ${TICKET_UPDATES.length}`);
  }
}

async function resolveProjectContext(baseUrl, authHeader) {
  let myself;
  try {
    myself = await jiraRequest(baseUrl, authHeader, '/rest/api/3/myself');
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    throw new Error(
      `Jira authentication check failed (${detail}). Verify JIRA_EMAIL matches the token owner and JIRA_API_TOKEN is a classic (unscoped) Atlassian API token.`,
    );
  }
  if (!myself?.active) {
    throw new Error('Jira authentication check failed: authenticated user account is inactive.');
  }

  const permsRes = await jiraRequest(
    baseUrl,
    authHeader,
    `/rest/api/3/mypermissions?projectKey=${PROJECT_KEY}&permissions=${REQUIRED_PERMISSIONS.join(',')}`,
  );
  const perms = permsRes?.permissions || {};
  const missingPermissions = REQUIRED_PERMISSIONS.filter((perm) => perms?.[perm]?.havePermission !== true);
  if (missingPermissions.length > 0) {
    throw new Error(`Missing required Jira permissions in project ${PROJECT_KEY}: ${missingPermissions.join(', ')}`);
  }

  const project = await jiraRequest(baseUrl, authHeader, `/rest/api/3/project/${PROJECT_KEY}`);
  const rawTypes = Array.isArray(project?.issueTypes) ? project.issueTypes : [];
  const issueTypeByName = new Map();
  for (const t of rawTypes) {
    if (typeof t?.name === 'string' && !t.subtask) {
      issueTypeByName.set(t.name.trim().toLowerCase(), { id: String(t.id), name: t.name.trim() });
    }
  }

  const users = await jiraRequest(
    baseUrl,
    authHeader,
    `/rest/api/3/user/assignable/search?project=${PROJECT_KEY}&query=${encodeURIComponent('divyans')}&maxResults=10`,
  );
  const matchedUser = Array.isArray(users)
    ? users.find((u) => {
        const display = String(u?.displayName || '').toLowerCase();
        const email = String(u?.emailAddress || '').toLowerCase();
        return display.includes('divyans') || email.includes('divyans');
      }) || users[0]
    : null;

  return {
    actorLabel: typeof myself?.displayName === 'string' && myself.displayName.trim() ? myself.displayName.trim() : 'authenticated user',
    issueTypeByName,
    assigneeAccountId: matchedUser?.accountId ? String(matchedUser.accountId) : null,
    assigneeLabel: matchedUser?.displayName || TARGET_ASSIGNEE_QUERY,
  };
}

function resolveEditableTargetIssueType(item, currentType, editFields, ctx) {
  if (currentType.toLowerCase() === item.issueType.toLowerCase()) {
    return { needsChange: false, targetType: null, note: null };
  }

  const projectTypeMeta = ctx.issueTypeByName.get(item.issueType.toLowerCase());
  if (!projectTypeMeta) {
    return {
      needsChange: true,
      targetType: null,
      note: `project ${PROJECT_KEY} does not expose non-subtask issue type "${item.issueType}"`,
    };
  }

  if (!editFields?.issuetype) {
    return {
      needsChange: true,
      targetType: null,
      note: 'issuetype field is not editable in issue editmeta',
    };
  }

  const allowedValues = Array.isArray(editFields.issuetype.allowedValues)
    ? editFields.issuetype.allowedValues
    : [];
  const editableTarget = allowedValues.find(
    (t) => typeof t?.name === 'string' && !t.subtask && t.name.trim().toLowerCase() === item.issueType.toLowerCase(),
  );
  if (!editableTarget?.id) {
    const allowedNames = allowedValues.map((t) => t?.name).filter(Boolean).join(', ') || 'none';
    return {
      needsChange: true,
      targetType: null,
      note: `issuetype "${item.issueType}" not allowed by editmeta (allowed: ${allowedNames})`,
    };
  }

  return {
    needsChange: true,
    targetType: {
      id: String(editableTarget.id),
      name: String(editableTarget.name).trim(),
    },
    note: null,
  };
}

function resolveTargetAssigneePlan(spec, currentAssigneeAccountId, currentAssigneeLabel, allowUnassign) {
  if (spec.assignee === 'Unassigned') {
    if (currentAssigneeAccountId && !allowUnassign) {
      return {
        action: 'preserve',
        label: `${currentAssigneeLabel} (preserved; pass --allow-unassign to unassign)`,
        payloadValue: undefined,
        warning: `preserving existing assignee "${currentAssigneeLabel}" (pass --allow-unassign to unassign)`,
      };
    }
    return {
      action: 'unassign',
      label: 'Unassigned',
      payloadValue: null,
      warning: null,
    };
  }
  return {
    action: 'assign',
    label: spec.assignee,
    payloadValue: undefined, // resolved via ctx.assigneeAccountId inside buildFieldUpdatePayload
    warning: null,
  };
}

function buildFieldUpdatePayload(spec, editFields, ctx, options = {}) {
  const fields = {
    summary: spec.summary,
    description: toAdfDoc(spec.description),
  };

  if (spec.parentKey && editFields?.parent) {
    fields.parent = { key: spec.parentKey };
  }

  if (spec.priority && editFields?.priority) {
    fields.priority = { name: spec.priority };
  }

  if (editFields?.assignee) {
    const assigneePlan = resolveTargetAssigneePlan(
      spec,
      options.currentAssigneeAccountId || null,
      options.currentAssigneeLabel || 'Unassigned',
      Boolean(options.allowUnassign),
    );
    if (assigneePlan.action === 'unassign') {
      fields.assignee = null;
    } else if (assigneePlan.action === 'assign' && ctx.assigneeAccountId) {
      fields.assignee = { accountId: ctx.assigneeAccountId };
    }
  }

  return fields;
}

async function main() {
  assertPlanInvariants();
  const apply = process.argv.includes('--apply');
  const allowUnassign = process.argv.includes('--allow-unassign');
  const baseUrl = normalizeBaseUrl(process.env.JIRA_BASE_URL);
  const email = process.env.JIRA_EMAIL?.trim() || '';
  const token = process.env.JIRA_API_TOKEN?.trim() || '';

  if (apply && (!email || !token)) {
    console.error('Missing JIRA_EMAIL or JIRA_API_TOKEN. Run without --apply for an offline dry-run preview.');
    process.exitCode = 1;
    return;
  }

  if (!email || !token) {
    console.log(`[DRY-RUN (offline)] Target site: ${baseUrl} (project ${PROJECT_KEY})`);
    console.log('Set JIRA_EMAIL and JIRA_API_TOKEN to inspect live issues, transitions, and editmeta.');
    console.log('Planned in-place PUT updates & transitions:\n');
    for (const item of TICKET_UPDATES) {
      console.log(`${item.key} [${item.issueType}] parent=${item.parentKey ?? '—'} status="${item.status}" priority=${item.priority} assignee=${item.assignee}`);
      console.log(`  Summary: ${item.summary}`);
      for (const line of item.description) {
        console.log(`  ${line}`);
      }
      console.log('');
    }
    return;
  }

  const authHeader = `Basic ${Buffer.from(`${email}:${token}`, 'utf8').toString('base64')}`;
  const ctx = await resolveProjectContext(baseUrl, authHeader);
  console.log(`[${apply ? 'APPLY' : 'DRY-RUN (live preflight)'}] Site: ${baseUrl} | Actor: ${ctx.actorLabel} | Resolved assignee: ${ctx.assigneeLabel}`);

  for (const item of TICKET_UPDATES) {
    const issue = await jiraRequest(
      baseUrl,
      authHeader,
      `/rest/api/3/issue/${item.key}?expand=editmeta,changelog&fields=summary,description,status,issuetype,priority,parent,assignee,created,comment,attachment,worklog,issuelinks`,
    );
    const beforeSnapshot = captureHistorySnapshot(issue);
    const transRes = await jiraRequest(baseUrl, authHeader, `/rest/api/3/issue/${item.key}/transitions`);
    const transitions = Array.isArray(transRes?.transitions) ? transRes.transitions : [];
    const editFields = issue?.editmeta?.fields || {};
    const currentType = String(issue?.fields?.issuetype?.name || '');
    const currentStatus = String(issue?.fields?.status?.name || '');
    const currentSummary = String(issue?.fields?.summary || '');
    const currentParent = String(issue?.fields?.parent?.key || '—');
    const currentAssigneeAccountId = issue?.fields?.assignee?.accountId ? String(issue.fields.assignee.accountId) : null;
    const currentAssigneeLabel = String(issue?.fields?.assignee?.displayName || 'Unassigned');
    const currentDescriptionLines = formatAdfSummaryLines(issue?.fields?.description);
    const createdDate = beforeSnapshot.created;
    const typeCheck = resolveEditableTargetIssueType(item, currentType, editFields, ctx);
    const assigneePlan = resolveTargetAssigneePlan(item, currentAssigneeAccountId, currentAssigneeLabel, allowUnassign);
    const targetTransition = transitions.find(
      (t) => String(t?.name || '').trim().toLowerCase() === item.status.toLowerCase()
        || String(t?.to?.name || '').trim().toLowerCase() === item.status.toLowerCase(),
    );

    if (!apply) {
      const notes = [];
      if (typeCheck.needsChange && typeCheck.note) notes.push(typeCheck.note);
      if (assigneePlan.warning) notes.push(assigneePlan.warning);
      if (item.priority && !editFields.priority) notes.push('priority not editable via editmeta (would skip)');
      if (item.parentKey && !editFields.parent && !typeCheck.needsChange) notes.push('parent not editable via editmeta (would skip)');
      if (currentStatus.toLowerCase() !== item.status.toLowerCase() && !targetTransition) {
        notes.push(`missing workflow transition to "${item.status}" (available: ${transitions.map((t) => t.name).join(', ') || 'none'})`);
      }
      console.log(
        `${item.key} (id=${beforeSnapshot.id}, Created ${createdDate.slice(0, 10)}, comments=${beforeSnapshot.comments}, changelog=${beforeSnapshot.changelogTotal})${notes.length ? ` [WARN: ${notes.join('; ')}]` : ''}`,
      );
      console.log(`  Type: ${currentType} -> ${item.issueType} | Parent: ${currentParent} -> ${item.parentKey ?? '—'} | Status: ${currentStatus} -> ${item.status} | Assignee: ${currentAssigneeLabel} -> ${assigneePlan.label}`);
      console.log(`  Summary (before): ${currentSummary}`);
      console.log(`  Summary (after):  ${item.summary}`);
      console.log(`  Desc (before):    ${currentDescriptionLines.join(' | ')}`);
      console.log(`  Desc (after):     ${item.description.join(' | ')}`);
      continue;
    }

    // Step 1: Update issue type first if needed (Epics run before children in TICKET_UPDATES).
    if (typeCheck.needsChange) {
      if (!typeCheck.targetType) {
        throw new Error(`${item.key}: ${typeCheck.note}`);
      }
      await jiraRequest(baseUrl, authHeader, `/rest/api/3/issue/${item.key}`, {
        method: 'PUT',
        body: JSON.stringify({ fields: { issuetype: { id: typeCheck.targetType.id } } }),
      });
    }

    // Step 2: Re-read editmeta after type change (including all target fields) and update in-place.
    const latest = await jiraRequest(
      baseUrl,
      authHeader,
      `/rest/api/3/issue/${item.key}?expand=editmeta&fields=summary,description,status,issuetype,priority,parent,assignee`,
    );
    const latestEditFields = latest?.editmeta?.fields || {};
    const fields = buildFieldUpdatePayload(item, latestEditFields, ctx, {
      currentAssigneeAccountId,
      currentAssigneeLabel,
      allowUnassign,
    });
    await jiraRequest(baseUrl, authHeader, `/rest/api/3/issue/${item.key}`, {
      method: 'PUT',
      body: JSON.stringify({ fields }),
    });

    if (assigneePlan.warning) {
      console.warn(`WARN ${item.key}: ${assigneePlan.warning}`);
    }

    if (item.priority && !latestEditFields.priority) {
      console.warn(`WARN ${item.key}: Priority field not editable via REST editmeta; skipped priority.`);
    }
    if (item.parentKey && !latestEditFields.parent) {
      console.warn(`WARN ${item.key}: Parent field not editable via REST editmeta; skipped parent=${item.parentKey}.`);
    }

    // Step 3: Transition workflow status if changed and transition exists.
    if (currentStatus.toLowerCase() !== item.status.toLowerCase()) {
      if (targetTransition?.id) {
        await jiraRequest(baseUrl, authHeader, `/rest/api/3/issue/${item.key}/transitions`, {
          method: 'POST',
          body: JSON.stringify({ transition: { id: String(targetTransition.id) } }),
        });
      } else {
        console.warn(
          `WARN ${item.key}: No workflow transition matches "${item.status}" (available: ${transitions.map((t) => t.name).join(', ') || 'none'}).`,
        );
      }
    }

    // Step 4: Post-update read-only verification that key, id, created date, comments, and history stayed intact.
    const afterIssue = await jiraRequest(
      baseUrl,
      authHeader,
      `/rest/api/3/issue/${item.key}?expand=changelog&fields=summary,status,issuetype,parent,assignee,created,comment,attachment,worklog,issuelinks`,
    );
    const afterSnapshot = captureHistorySnapshot(afterIssue);
    assertHistoryPreserved(item.key, beforeSnapshot, afterSnapshot);

    console.log(
      `UPDATED ${item.key} (id=${afterSnapshot.id}, Created ${createdDate.slice(0, 10)}, comments=${afterSnapshot.comments}, changelog=${afterSnapshot.changelogTotal}) -> [${item.issueType}] ${item.summary} (${item.status})`,
    );
  }
}

function isDirectRun() {
  if (!process.argv[1]) return false;
  try {
    return import.meta.url === pathToFileURL(realpathSync(path.resolve(process.argv[1]))).href;
  } catch {
    return import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;
  }
}

export {
  TICKET_UPDATES,
  REQUIRED_PERMISSIONS,
  jiraRequest,
  captureHistorySnapshot,
  assertHistoryPreserved,
  assertPlanInvariants,
  resolveTargetAssigneePlan,
  buildFieldUpdatePayload,
  resolveProjectContext,
  resolveEditableTargetIssueType,
  main,
};

if (isDirectRun()) {
  main().catch((err) => {
    console.error(err instanceof Error ? err.message : String(err));
    process.exitCode = 1;
  });
}
