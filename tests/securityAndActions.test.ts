import test from 'node:test';
import assert from 'node:assert/strict';
import { computeBlastRadius } from '../src/domain/blastRadius';
import {
  assertJiraIssueKey,
  assertNonEmptyText,
  assertPositiveNumber,
  assertSafeId,
  stripControlChars,
  ValidationError,
} from '../src/domain/validation';
import { BlastRadiusInput, LotEdge, ComponentLot } from '../src/domain/types';
import { isMissingTableError } from '../src/storage/repository';

test('stripControlChars strips ASCII control characters while keeping tabs/newlines', () => {
  const dirty = 'LOT-402\u0000\u0007\nLine2\tTab';
  assert.equal(stripControlChars(dirty), 'LOT-402\nLine2\tTab');
});

test('assertSafeId blocks SQL/JQL injection characters', () => {
  assert.throws(() => assertSafeId("lot-402' OR '1'='1", 'lotId'), ValidationError);
  assert.throws(() => assertSafeId('lot-402; DROP TABLE', 'lotId'), ValidationError);
  assert.throws(() => assertSafeId('', 'lotId'), ValidationError);
});

test('assertNonEmptyText rejects whitespace-only and oversized strings', () => {
  assert.throws(() => assertNonEmptyText('   ', 'reason', 100), ValidationError);
  assert.throws(() => assertNonEmptyText('a'.repeat(101), 'reason', 100), ValidationError);
});

test('computeBlastRadius enforces bounded traversal on cyclic and large graphs', () => {
  const lots: ComponentLot[] = [];
  const edges: LotEdge[] = [];
  for (let i = 0; i < 600; i += 1) {
    lots.push({
      id: `lot-${i}`,
      lotCode: `LOT-${i}`,
      partNumber: 'P-1',
      partName: 'Part',
      supplierId: 'sup-1',
      status: 'AT_RISK',
      unitCount: 10,
      unitCostUsd: 5,
    });
    if (i > 0) {
      edges.push({ sourceId: `lot-${i - 1}`, targetId: `lot-${i}`, relation: 'SUPPLIES' });
    }
  }
  edges.push({ sourceId: 'lot-10', targetId: 'lot-0', relation: 'SUPPLIES' });

  const input: BlastRadiusInput = {
    rootId: 'lot-0',
    suppliers: [],
    lots,
    assemblies: [],
    artifacts: [],
    edges,
    maxHops: 6,
  };
  const result = computeBlastRadius(input);
  assert.ok(result.graphNodes.length <= 500);
});

test('isMissingTableError detects nested ForgeSQLAPIError context.debug ER_NO_SUCH_TABLE', () => {
  const forgeErr = {
    message: 'Unknown SQL execution error',
    context: {
      debug: {
        code: 'ER_NO_SUCH_TABLE',
        errno: 1146,
        message: "Table 'rt_assemblies' doesn't exist",
      },
    },
  };
  assert.equal(isMissingTableError(forgeErr), true);
  assert.equal(isMissingTableError(new Error('Other failure')), false);
});

test('assertPositiveNumber and assertJiraIssueKey reject malformed inputs', () => {
  assert.equal(assertPositiveNumber('145.556', 'unitCostUsd', 1000), 145.56);
  assert.throws(() => assertPositiveNumber(0, 'unitCostUsd', 1000), ValidationError);
  assert.throws(() => assertPositiveNumber(-5, 'unitCostUsd', 1000), ValidationError);
  assert.throws(() => assertPositiveNumber(1001, 'unitCostUsd', 1000), ValidationError);
  assert.equal(assertJiraIssueKey('KAN-12'), 'KAN-12');
  assert.throws(() => assertJiraIssueKey('kan-12'), ValidationError);
  assert.throws(() => assertJiraIssueKey('KAN-1; DROP TABLE'), ValidationError);
});
