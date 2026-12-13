import test, { mock } from 'node:test';
import assert from 'node:assert/strict';
import api from '@forge/api';
import { kvs } from '@forge/kvs';
import { sql } from '@forge/sql';
import { uiResolverHandler } from '../src/handlers/uiResolver';

function setFakeForgeRuntime(env: {
  environmentType: string;
  environmentId: string;
  remainingMs?: number;
} | null) {
  const g = globalThis as Record<string, unknown>;
  const prev = g.__forge_runtime__;
  if (env === null) {
    delete g.__forge_runtime__;
  } else {
    g.__forge_runtime__ = {
      appContext: {
        appId: '9f330072-e4e5-40e9-9ced-b4c826a3a741',
        appVersion: '2.46.0',
        environmentId: env.environmentId,
        environmentType: env.environmentType,
        invocationId: 'inv-w75',
        installationId: 'inst-w75',
        functionKey: 'ui-resolver',
        moduleType: 'jira:projectPage',
        moduleKey: 'recalltwin-command-center',
      },
      lambdaContext: {
        awsRequestId: 'aws-w75',
        getRemainingTimeInMillis: () => env.remainingMs ?? 24_000,
      },
      tracing: { traceId: 't1', spanId: 's1' },
      metrics: { counter: () => ({ incr: () => {} }), timing: () => ({ measure: () => ({ stop: () => {} }) }) },
      featureFlags: () => false,
    };
  }
  return () => {
    if (prev === undefined) {
      delete g.__forge_runtime__;
    } else {
      g.__forge_runtime__ = prev;
    }
  };
}

test('Wave 7.5: Rejects non-admin, non-dev environments, missing/malformed project scope, and wrong confirmation with zero KVS/SQL calls', async (t) => {
  let kvsCallCount = 0;
  let sqlCallCount = 0;

  const restoreRuntime = setFakeForgeRuntime({
    environmentType: 'PRODUCTION',
    environmentId: '4d57273c-875a-4f87-9553-737624b8d5fa',
  });
  const entityMock = mock.method(kvs, 'entity', () => {
    kvsCallCount += 1;
    throw new Error('Unexpected kvs.entity call');
  });
  const transactMock = mock.method(kvs, 'transact', () => {
    kvsCallCount += 1;
    throw new Error('Unexpected kvs.transact call');
  });
  const prepMock = mock.method(sql, 'prepare', () => {
    sqlCallCount += 1;
    throw new Error('Unexpected sql.prepare call');
  });
  const ddlMock = mock.method(sql, 'executeDDL', () => {
    sqlCallCount += 1;
    throw new Error('Unexpected sql.executeDDL call');
  });

  let jiraAdminAllowed = true;
  const jiraMock = mock.method(api, 'asUser', () => ({
    requestJira: async () =>
      new Response(
        JSON.stringify({ permissions: { ADMINISTER_PROJECTS: { havePermission: jiraAdminAllowed } } }),
        { status: 200 },
      ),
  }));

  t.after(() => {
    restoreRuntime();
    entityMock.mock.restore();
    transactMock.mock.restore();
    prepMock.mock.restore();
    ddlMock.mock.restore();
    jiraMock.mock.restore();
  });

  const baseReq = (projectKey = 'KAN', confirm = 'WAVE_75_READONLY_DIAG') =>
    ({
      call: { functionKey: 'runWave75ReadOnlyDiagnostics', payload: { confirm } },
      context: { extension: { project: { key: projectKey } } },
    }) as const;

  // 1. Rejects PRODUCTION environment even for admin user
  await assert.rejects(
    () => uiResolverHandler(baseReq(), { principal: { accountId: 'admin-1' } }),
    /strictly restricted to the RecallTwin development environment/,
  );

  // 2. Rejects STAGING environment
  setFakeForgeRuntime({ environmentType: 'STAGING', environmentId: '2e49e332-1ad6-40d9-97d4-64ca4f1db0f8' });
  await assert.rejects(
    () => uiResolverHandler(baseReq(), { principal: { accountId: 'admin-1' } }),
    /strictly restricted to the RecallTwin development environment/,
  );

  // 3. Rejects missing runtime context
  setFakeForgeRuntime(null);
  await assert.rejects(
    () => uiResolverHandler(baseReq(), { principal: { accountId: 'admin-1' } }),
    /active Forge development runtime context/,
  );

  // 4. Restore valid DEV runtime; test non-admin, unauthenticated, malformed/GLOBAL project, bad confirmation
  setFakeForgeRuntime({ environmentType: 'DEVELOPMENT', environmentId: '6c307a1c-bd82-4935-bafb-ddb6b19a0c93' });

  await assert.rejects(
    () => uiResolverHandler(baseReq(), {}),
    /Authenticated user is required/,
  );
  await assert.rejects(
    () => uiResolverHandler(baseReq('GLOBAL'), { principal: { accountId: 'admin-1' } }),
    /Malformed or GLOBAL Jira project key/,
  );
  await assert.rejects(
    () => uiResolverHandler(baseReq('KAN!@#'), { principal: { accountId: 'admin-1' } }),
    /Malformed or GLOBAL Jira project key/,
  );
  await assert.rejects(
    () => uiResolverHandler(baseReq('KAN', 'WRONG'), { principal: { accountId: 'admin-1' } }),
    /Explicit confirmation/,
  );

  jiraAdminAllowed = false;
  await assert.rejects(
    () => uiResolverHandler(baseReq(), { principal: { accountId: 'non-admin' } }),
    /ADMINISTER_PROJECTS permission is required/,
  );

  assert.equal(kvsCallCount, 0);
  assert.equal(sqlCallCount, 0);
});

test('Wave 7.5: Authorized DEV project admin runs isolated KVS tests & read-only SQL inspection with zero DDL, global-lease isolation, and redacted output', async (t) => {
  const restoreRuntime = setFakeForgeRuntime({
    environmentType: 'DEVELOPMENT',
    environmentId: '6c307a1c-bd82-4935-bafb-ddb6b19a0c93',
    remainingMs: 24_000,
  });

  // Speed up TTL timer sleep in unit test cleanly without modifying production delays
  let nowMs = 1_700_000_000_000;
  const nowMock = mock.method(Date, 'now', () => nowMs);
  const origSetTimeout = globalThis.setTimeout;
  const timeoutMock = mock.method(globalThis, 'setTimeout', ((fn: () => void, ms?: number) => {
    nowMs += ms ?? 0;
    return origSetTimeout(fn, 1);
  }) as typeof setTimeout);

  const entityStore = new Map<string, { value: unknown; expiresAtMs?: number }>();
  entityStore.set('migration-lease:schema:migration:global:lease', {
    value: {
      owner: 'prod-global-lock-owner',
      acquiredAt: '2026-12-13T00:00:00.000Z',
      expiresAtIso: new Date(nowMs + 60_000).toISOString(),
    },
  });

  let plainDeletes = 0;
  let unconditionalEntityDeletes = 0;
  let ddlCalls = 0;
  const sqlQueries: string[] = [];

  const getLive = (scoped: string) => {
    const entry = entityStore.get(scoped);
    if (!entry) return undefined;
    if (entry.expiresAtMs !== undefined && nowMs >= entry.expiresAtMs) {
      entityStore.delete(scoped);
      return undefined;
    }
    return entry.value;
  };

  const entityMock = mock.method(kvs, 'entity', (entityName: string) => ({
    get: async (k: string) => getLive(`${entityName}:${k}`),
    set: async (k: string, v: unknown, opts?: { keyPolicy?: string; ttl?: { value: number; unit: string } }) => {
      assert.equal(entityName, 'migration-lease');
      assert.notEqual(k, 'schema:migration:global:lease');
      const scoped = `${entityName}:${k}`;
      if (opts?.keyPolicy === 'FAIL_IF_EXISTS' && getLive(scoped) !== undefined) {
        const err = new Error('Key already exists (FAIL_IF_EXISTS)') as Error & {
          code: string;
          responseDetails: { status: number };
        };
        err.code = 'KEY_ALREADY_EXISTS';
        err.responseDetails = { status: 409 };
        throw err;
      }
      const ttlMs = opts?.ttl?.unit === 'SECONDS' ? opts.ttl.value * 1000 : undefined;
      entityStore.set(scoped, { value: v, expiresAtMs: ttlMs ? nowMs + ttlMs : undefined });
    },
    delete: async () => {
      unconditionalEntityDeletes += 1;
      throw new Error('Unconditional entity.delete() must not be called');
    },
  }));

  const transactMock = mock.method(kvs, 'transact', () => {
    const ops: Array<() => void> = [];
    const builder = {
      set(
        key: string,
        val: unknown,
        entity?: { entityName: string; conditions?: { filters(): Array<{ property: string; condition: string; values: unknown[] }> } },
        opts?: { ttl?: { value: number; unit: string } },
      ) {
        ops.push(() => {
          assert.notEqual(key, 'schema:migration:global:lease');
          const scoped = `${entity?.entityName}:${key}`;
          const cur = getLive(scoped) as Record<string, unknown> | undefined;
          for (const f of entity?.conditions?.filters() ?? []) {
            if (!cur || f.condition !== 'EQUAL_TO' || cur[f.property] !== f.values[0]) {
              const err = new Error('CONDITION_FAILED') as Error & { code: string; responseDetails: { status: number } };
              err.code = 'CONDITION_FAILED';
              err.responseDetails = { status: 409 };
              throw err;
            }
          }
          const ttlMs = opts?.ttl?.unit === 'SECONDS' ? opts.ttl.value * 1000 : undefined;
          entityStore.set(scoped, { value: val, expiresAtMs: ttlMs ? nowMs + ttlMs : undefined });
        });
        return builder;
      },
      delete(
        key: string,
        entity?: { entityName: string; conditions?: { filters(): Array<{ property: string; condition: string; values: unknown[] }> } },
      ) {
        ops.push(() => {
          assert.notEqual(key, 'schema:migration:global:lease');
          const scoped = `${entity?.entityName}:${key}`;
          const cur = getLive(scoped) as Record<string, unknown> | undefined;
          for (const f of entity?.conditions?.filters() ?? []) {
            if (!cur || f.condition !== 'EQUAL_TO' || cur[f.property] !== f.values[0]) {
              const err = new Error('CONDITION_FAILED') as Error & { code: string; responseDetails: { status: number } };
              err.code = 'CONDITION_FAILED';
              err.responseDetails = { status: 409 };
              throw err;
            }
          }
          entityStore.delete(scoped);
        });
        return builder;
      },
      async execute() {
        for (const op of ops) op();
      },
    };
    return builder;
  });

  const plainDelMock = mock.method(kvs, 'delete', async () => {
    plainDeletes += 1;
  });

  const ddlMock = mock.method(sql, 'executeDDL', async () => {
    ddlCalls += 1;
    return { rows: [] };
  });

  const prepMock = mock.method(sql, 'prepare', (stmt: string) => {
    const q = stmt.replace(/\s+/g, ' ').trim();
    sqlQueries.push(q);
    const handle = {
      bindParams: () => handle,
      execute: async () => {
        if (q === 'SHOW TABLES') {
          return {
            rows: [
              { Tables_in_db: '__migrations' },
              { Tables_in_db: 'rt_component_lots' },
              { Tables_in_db: 'rt_sbom_documents' },
            ],
          };
        }
        if (q.includes('FROM __migrations')) {
          return {
            rows: [
              { name: 'v001_suppliers_and_lots', row_count: 1, first_migrated_at: '2026-12-08T11:00:00Z' },
              { name: 'v019_sbom_serial_unique', row_count: 1, first_migrated_at: '2026-12-08T11:00:01Z' },
            ],
          };
        }
        if (q === "SHOW COLUMNS FROM rt_sbom_documents LIKE 'serial_number'") {
          return { rows: [{ Type: 'varchar(255)' }] };
        }
        if (q === 'SHOW INDEX FROM rt_sbom_documents') {
          return { rows: [{ Key_name: 'PRIMARY', Non_unique: 0, Column_name: 'id', Seq_in_index: 1 }] };
        }
        if (q === "SHOW COLUMNS FROM rt_component_lots LIKE 'unit_cost_usd'") {
          return { rows: [{ Type: 'double' }] };
        }
        return { rows: [] };
      },
    };
    return handle;
  });

  const jiraMock = mock.method(api, 'asUser', () => ({
    requestJira: async () =>
      new Response(JSON.stringify({ permissions: { ADMINISTER_PROJECTS: { havePermission: true } } }), {
        status: 200,
      }),
  }));

  t.after(() => {
    restoreRuntime();
    nowMock.mock.restore();
    timeoutMock.mock.restore();
    entityMock.mock.restore();
    transactMock.mock.restore();
    plainDelMock.mock.restore();
    ddlMock.mock.restore();
    prepMock.mock.restore();
    jiraMock.mock.restore();
  });

  const res = (await uiResolverHandler(
    {
      call: { functionKey: 'runWave75ReadOnlyDiagnostics', payload: { confirm: 'WAVE_75_READONLY_DIAG' } },
      context: { extension: { project: { key: 'KAN' } } },
    },
    { principal: { accountId: 'acc-admin-secret-99' } },
  )) as Record<string, unknown>;

  const kvsDiag = res.kvsDiagnostics as Record<string, unknown>;
  assert.equal((kvsDiag.createFailIfExists as { passed: boolean }).passed, true);
  assert.equal((kvsDiag.duplicateRejected as { passed: boolean }).passed, true);
  assert.equal((kvsDiag.ownerRenew as { passed: boolean }).passed, true);
  assert.equal((kvsDiag.staleRenewRejected as { passed: boolean }).passed, true);
  assert.equal((kvsDiag.staleDeleteRejected as { passed: boolean }).passed, true);
  assert.equal((kvsDiag.ownerDelete as { passed: boolean }).passed, true);
  assert.equal(
    (kvsDiag.ttlExpiryReacquire as { status: string }).status,
    'REACQUIRED_AFTER_TTL',
  );
  assert.equal(kvsDiag.cleanupAttempted, true);

  // Global lease remained completely untouched and temporary diag keys were cleaned up
  assert.equal(entityStore.size, 1);
  assert.equal(
    (entityStore.get('migration-lease:schema:migration:global:lease')?.value as { owner: string }).owner,
    'prod-global-lock-owner',
  );
  assert.equal(plainDeletes, 0);
  assert.equal(unconditionalEntityDeletes, 0);

  // SQL had ZERO DDL calls and reported pendingMigrations cleanly without executing ensureSchema
  const sqlDiag = res.sqlReadOnlyDiagnostics as {
    ddlExecuted: boolean;
    ensureSchemaCalled: boolean;
    pendingMigrations: string[];
    sbomSerialColumnType: string | null;
    lotUnitCostColumnType: string | null;
  };
  assert.equal(ddlCalls, 0);
  assert.equal(sqlDiag.ddlExecuted, false);
  assert.equal(sqlDiag.ensureSchemaCalled, false);
  assert.ok(sqlDiag.pendingMigrations.includes('v020_advisories'));
  assert.equal(sqlDiag.sbomSerialColumnType, 'varchar(255)');
  assert.equal(sqlDiag.lotUnitCostColumnType, 'double');
  assert.ok(sqlQueries.every((q) => q.startsWith('SHOW ') || q.startsWith('SELECT ')));

  // No accountId or projectKey leaked in response
  const serialized = JSON.stringify(res);
  assert.ok(!serialized.includes('acc-admin-secret-99'));
  assert.ok(!serialized.includes('"KAN"'));
});
