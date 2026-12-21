import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

interface HistorySnapshot {
  id: string;
  key: string;
  created: string;
  comments: number;
  commentIds: string[] | null;
  worklogs: number;
  worklogIds: string[] | null;
  attachments: number;
  attachmentIds: string[];
  issuelinks: number;
  issuelinkIds: string[];
  changelogTotal: number;
  changelogIds: string[] | null;
}

interface CleanupModule {
  TICKET_UPDATES: Array<{
    key: string;
    issueType: string;
    parentKey: string | null;
    summary: string;
    status: string;
    priority: string;
    assignee: string;
    description: string[];
  }>;
  REQUIRED_PERMISSIONS: string[];
  jiraRequest: (baseUrl: string, authHeader: string, reqPath: string, init?: RequestInit) => Promise<unknown>;
  captureHistorySnapshot: (issue: unknown) => HistorySnapshot;
  assertHistoryPreserved: (key: string, before: HistorySnapshot, after: HistorySnapshot) => void;
  assertPlanInvariants: () => void;
  resolveTargetAssigneePlan: (
    spec: { assignee: string },
    currentAssigneeAccountId: string | null,
    currentAssigneeLabel: string,
    allowUnassign: boolean,
  ) => { action: string; label: string; payloadValue: unknown; warning: string | null };
  buildFieldUpdatePayload: (
    spec: { summary: string; description: string[]; parentKey: string | null; priority: string; assignee: string },
    editFields: Record<string, unknown>,
    ctx: { assigneeAccountId: string | null },
    options?: {
      currentAssigneeAccountId?: string | null;
      currentAssigneeLabel?: string;
      allowUnassign?: boolean;
    },
  ) => Record<string, unknown>;
  resolveProjectContext: (baseUrl: string, authHeader: string) => Promise<{
    actorLabel: string;
    issueTypeByName: Map<string, { id: string; name: string }>;
    assigneeAccountId: string | null;
    assigneeLabel: string;
  }>;
  resolveEditableTargetIssueType: (
    item: { issueType: string },
    currentType: string,
    editFields: Record<string, unknown>,
    ctx: { issueTypeByName: Map<string, { id: string; name: string }> },
  ) => { needsChange: boolean; targetType: { id: string; name: string } | null; note: string | null };
}

async function loadCleanupModule(): Promise<CleanupModule> {
  const scriptUrl = pathToFileURL(path.resolve(process.cwd(), 'scripts/cleanup-kan-tickets.mjs')).href;
  const dynamicImport = new Function('u', 'return import(u)') as (u: string) => Promise<CleanupModule>;
  return dynamicImport(scriptUrl);
}

test('resolveProjectContext checks myself first and fails without exposing credentials', async () => {
  const mod = await loadCleanupModule();
  const calledPaths: string[] = [];
  const originalFetch = globalThis.fetch;

  globalThis.fetch = (async (input: string | URL | Request) => {
    const url = new URL(String(input));
    calledPaths.push(`${url.pathname}${url.search}`);
    return new Response(JSON.stringify({ message: 'Client must be authenticated to access this resource.' }), {
      status: 401,
      headers: { 'Content-Type': 'application/json' },
    });
  }) as typeof fetch;

  try {
    const fakeSecretToken = 'secret-token-never-print';
    const fakeAuth = `Basic ${Buffer.from(`user@example.com:${fakeSecretToken}`, 'utf8').toString('base64')}`;
    await assert.rejects(
      () => mod.resolveProjectContext('https://ghytlouvy.atlassian.net', fakeAuth),
      (err: Error) => {
        assert.match(err.message, /\/rest\/api\/3\/myself -> HTTP 401/);
        assert.match(err.message, /classic \(unscoped\) Atlassian API token/);
        assert.equal(err.message.includes(fakeSecretToken), false);
        assert.equal(err.message.includes('user@example.com'), false);
        return true;
      },
    );
    assert.deepEqual(calledPaths, ['/rest/api/3/myself']);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('resolveProjectContext checks KAN permissions and project/KAN without calling createmeta', async () => {
  const mod = await loadCleanupModule();
  const calledPaths: string[] = [];
  const originalFetch = globalThis.fetch;

  globalThis.fetch = (async (input: string | URL | Request) => {
    const url = new URL(String(input));
    calledPaths.push(`${url.pathname}${url.search}`);
    if (url.pathname === '/rest/api/3/myself') {
      return new Response(JSON.stringify({ active: true, displayName: 'divyans_baserra' }), { status: 200 });
    }
    if (url.pathname === '/rest/api/3/mypermissions') {
      return new Response(
        JSON.stringify({
          permissions: {
            BROWSE_PROJECTS: { havePermission: true },
            EDIT_ISSUES: { havePermission: true },
            ASSIGN_ISSUES: { havePermission: true },
            TRANSITION_ISSUES: { havePermission: false },
          },
        }),
        { status: 200 },
      );
    }
    return new Response('{}', { status: 500 });
  }) as typeof fetch;

  try {
    await assert.rejects(
      () => mod.resolveProjectContext('https://ghytlouvy.atlassian.net', 'Basic ZmFrZQ=='),
      /Missing required Jira permissions in project KAN: TRANSITION_ISSUES/,
    );
    assert.deepEqual(calledPaths, [
      '/rest/api/3/myself',
      '/rest/api/3/mypermissions?projectKey=KAN&permissions=BROWSE_PROJECTS,EDIT_ISSUES,ASSIGN_ISSUES,TRANSITION_ISSUES',
    ]);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('resolveProjectContext uses GET /rest/api/3/project/KAN and skips createmeta', async () => {
  const mod = await loadCleanupModule();
  const calledPaths: string[] = [];
  const originalFetch = globalThis.fetch;

  globalThis.fetch = (async (input: string | URL | Request) => {
    const url = new URL(String(input));
    calledPaths.push(`${url.pathname}${url.search}`);
    if (url.pathname === '/rest/api/3/myself') {
      return new Response(JSON.stringify({ active: true, displayName: 'divyans_baserra' }), { status: 200 });
    }
    if (url.pathname === '/rest/api/3/mypermissions') {
      return new Response(
        JSON.stringify({
          permissions: {
            BROWSE_PROJECTS: { havePermission: true },
            EDIT_ISSUES: { havePermission: true },
            ASSIGN_ISSUES: { havePermission: true },
            TRANSITION_ISSUES: { havePermission: true },
          },
        }),
        { status: 200 },
      );
    }
    if (url.pathname === '/rest/api/3/project/KAN') {
      return new Response(
        JSON.stringify({
          issueTypes: [
            { id: '10001', name: 'Epic', subtask: false },
            { id: '10002', name: 'Subtask', subtask: true },
            { id: '10003', name: 'Task', subtask: false },
            { id: '10004', name: 'Story', subtask: false },
          ],
        }),
        { status: 200 },
      );
    }
    if (url.pathname === '/rest/api/3/user/assignable/search') {
      return new Response(JSON.stringify([{ accountId: 'acc-1', displayName: 'divyans_baserra' }]), { status: 200 });
    }
    return new Response('{}', { status: 500 });
  }) as typeof fetch;

  try {
    const ctx = await mod.resolveProjectContext('https://ghytlouvy.atlassian.net', 'Basic ZmFrZQ==');
    assert.equal(ctx.actorLabel, 'divyans_baserra');
    assert.equal(ctx.assigneeAccountId, 'acc-1');
    assert.deepEqual(ctx.issueTypeByName.get('story'), { id: '10004', name: 'Story' });
    assert.equal(ctx.issueTypeByName.has('subtask'), false);
    assert.equal(calledPaths.some((p) => p.includes('createmeta')), false);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('resolveEditableTargetIssueType validates intended changes against issue editmeta allowedValues', async () => {
  const mod = await loadCleanupModule();
  const ctx = {
    issueTypeByName: new Map([
      ['epic', { id: '10001', name: 'Epic' }],
      ['task', { id: '10003', name: 'Task' }],
      ['story', { id: '10004', name: 'Story' }],
    ]),
  };

  // Same type requires no editmeta allowedValues match (Jira omits current type like Epic).
  const unchanged = mod.resolveEditableTargetIssueType(
    { issueType: 'Epic' },
    'Epic',
    { issuetype: { allowedValues: [{ id: '10003', name: 'Task', subtask: false }] } },
    ctx,
  );
  assert.deepEqual(unchanged, { needsChange: false, targetType: null, note: null });

  // Changing Epic -> Story succeeds when Story is in editmeta.fields.issuetype.allowedValues.
  const validChange = mod.resolveEditableTargetIssueType(
    { issueType: 'Story' },
    'Epic',
    {
      issuetype: {
        allowedValues: [
          { id: '10003', name: 'Task', subtask: false },
          { id: '10004', name: 'Story', subtask: false },
        ],
      },
    },
    ctx,
  );
  assert.deepEqual(validChange, {
    needsChange: true,
    targetType: { id: '10004', name: 'Story' },
    note: null,
  });

  // Disallowed type change fails cleanly against editmeta allowedValues.
  const disallowed = mod.resolveEditableTargetIssueType(
    { issueType: 'Epic' },
    'Task',
    {
      issuetype: {
        allowedValues: [{ id: '10004', name: 'Story', subtask: false }],
      },
    },
    ctx,
  );
  assert.equal(disallowed.needsChange, true);
  assert.equal(disallowed.targetType, null);
  assert.match(disallowed.note ?? '', /not allowed by editmeta \(allowed: Story\)/);
});

test('KAN-1..KAN-12 plan invariants and unsupported priority skip remain intact', async () => {
  const mod = await loadCleanupModule();
  mod.assertPlanInvariants();
  assert.equal(mod.TICKET_UPDATES.length, 12);
  const kan9 = mod.TICKET_UPDATES.find((t) => t.key === 'KAN-9');
  assert.equal(kan9?.issueType, 'Task');

  const payload = mod.buildFieldUpdatePayload(
    {
      summary: 'Test summary',
      description: ['Line 1'],
      parentKey: 'KAN-1',
      priority: 'High',
      assignee: 'divyans_baserra',
    },
    { summary: true, description: true, assignee: true },
    { assigneeAccountId: 'acc-1' },
  );
  assert.equal('priority' in payload, false);
  assert.equal('parent' in payload, false);
  assert.deepEqual(payload.assignee, { accountId: 'acc-1' });
});

test('jiraRequest blocks DELETE and POST /rest/api/3/issue while allowing transitions', async () => {
  const mod = await loadCleanupModule();
  const originalFetch = globalThis.fetch;
  let fetchCalled = false;

  globalThis.fetch = (async () => {
    fetchCalled = true;
    return new Response('{}', { status: 200 });
  }) as typeof fetch;

  try {
    await assert.rejects(
      () => mod.jiraRequest('https://ghytlouvy.atlassian.net', 'Basic ZmFrZQ==', '/rest/api/3/issue/KAN-9', { method: 'DELETE' }),
      /Safety guard blocked disallowed Jira operation: DELETE \/rest\/api\/3\/issue\/KAN-9/,
    );
    await assert.rejects(
      () => mod.jiraRequest('https://ghytlouvy.atlassian.net', 'Basic ZmFrZQ==', '/rest/api/3/issue', { method: 'POST', body: '{}' }),
      /Safety guard blocked disallowed Jira operation: POST \/rest\/api\/3\/issue/,
    );
    assert.equal(fetchCalled, false);

    await mod.jiraRequest('https://ghytlouvy.atlassian.net', 'Basic ZmFrZQ==', '/rest/api/3/issue/KAN-9/transitions', {
      method: 'POST',
      body: JSON.stringify({ transition: { id: '31' } }),
    });
    assert.equal(fetchCalled, true);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('assertHistoryPreserved retains prior IDs while allowing appended changelog entries', async () => {
  const mod = await loadCleanupModule();
  const before = mod.captureHistorySnapshot({
    id: '10038',
    key: 'KAN-9',
    fields: {
      created: '2026-12-14T08:46:54.149+0530',
      comment: { total: 1, comments: [{ id: 'c-100' }] },
      worklog: { total: 0, worklogs: [] },
      attachment: [],
      issuelinks: [],
    },
    changelog: { total: 1, histories: [{ id: 'h-1' }] },
  });

  // Legitimate update + transition appends changelog entries without changing count equality.
  const afterValid = mod.captureHistorySnapshot({
    id: '10038',
    key: 'KAN-9',
    fields: {
      created: '2026-12-14T08:46:54.149+0530',
      comment: { total: 1, comments: [{ id: 'c-100' }] },
      worklog: { total: 0, worklogs: [] },
      attachment: [],
      issuelinks: [],
    },
    changelog: { total: 3, histories: [{ id: 'h-1' }, { id: 'h-2' }, { id: 'h-3' }] },
  });
  mod.assertHistoryPreserved('KAN-9', before, afterValid);

  assert.throws(
    () =>
      mod.assertHistoryPreserved('KAN-9', before, {
        ...afterValid,
        changelogIds: ['h-2', 'h-3'],
      }),
    /Pre-existing changelog entry missing/,
  );
  assert.throws(
    () =>
      mod.assertHistoryPreserved('KAN-9', before, {
        ...afterValid,
        commentIds: ['c-999'],
      }),
    /Pre-existing comment entry missing/,
  );
  assert.throws(
    () => mod.assertHistoryPreserved('KAN-9', before, { ...before, created: '2026-12-17T00:00:00.000+0530' }),
    /Created timestamp changed unexpectedly/,
  );
  assert.throws(
    () => mod.assertHistoryPreserved('KAN-9', before, { ...before, comments: 0, commentIds: [] }),
    /Existing comments, worklogs, attachments, or issuelinks decreased/,
  );
  assert.throws(
    () => mod.assertHistoryPreserved('KAN-9', before, { ...before, id: '99999' }),
    /Issue ID changed unexpectedly/,
  );
});

test('KAN-10..KAN-12 retain Release ID footers and KAN-12 keeps current assignee', async () => {
  const mod = await loadCleanupModule();
  for (const key of ['KAN-10', 'KAN-11', 'KAN-12']) {
    const item = mod.TICKET_UPDATES.find((t) => t.key === key);
    assert.ok(item);
    assert.equal(
      item.description.some((line) => line.includes('Release ID: CDX-EXPRESS-D628327CF1AB')),
      true,
    );
  }

  const kan12 = mod.TICKET_UPDATES.find((t) => t.key === 'KAN-12');
  assert.ok(kan12);
  assert.equal(kan12.assignee, 'divyans_baserra');

  const assignPayload = mod.buildFieldUpdatePayload(
    kan12,
    { summary: true, description: true, assignee: true, parent: true },
    { assigneeAccountId: 'acc-12' },
    { currentAssigneeAccountId: 'acc-12', currentAssigneeLabel: 'divyans_baserra', allowUnassign: false },
  );
  assert.deepEqual(assignPayload.assignee, { accountId: 'acc-12' });

  // Safeguard still preserves existing assignee when any spec asks for Unassigned without --allow-unassign.
  const preservedPlan = mod.resolveTargetAssigneePlan({ assignee: 'Unassigned' }, 'acc-12', 'divyans_baserra', false);
  assert.equal(preservedPlan.action, 'preserve');
  assert.match(preservedPlan.warning ?? '', /--allow-unassign/);

  const safePayload = mod.buildFieldUpdatePayload(
    { ...kan12, assignee: 'Unassigned' },
    { summary: true, description: true, assignee: true, parent: true },
    { assigneeAccountId: 'acc-12' },
    { currentAssigneeAccountId: 'acc-12', currentAssigneeLabel: 'divyans_baserra', allowUnassign: false },
  );
  assert.equal('assignee' in safePayload, false);

  const explicitUnassignPayload = mod.buildFieldUpdatePayload(
    { ...kan12, assignee: 'Unassigned' },
    { summary: true, description: true, assignee: true, parent: true },
    { assigneeAccountId: 'acc-12' },
    { currentAssigneeAccountId: 'acc-12', currentAssigneeLabel: 'divyans_baserra', allowUnassign: true },
  );
  assert.deepEqual(explicitUnassignPayload.assignee, null);
});
