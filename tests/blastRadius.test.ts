import test from 'node:test';
import assert from 'node:assert/strict';
import { computeBlastRadius, findSiblingExposedLots, rankUnloadedSme, simulateMitigation } from '../src/domain/blastRadius';
import { assertJiraIssueKey, assertLotStatus, ValidationError } from '../src/domain/validation';
import { BlastRadiusInput } from '../src/domain/types';

const SAMPLE_INPUT: BlastRadiusInput = {
  rootId: 'lot-402',
  suppliers: [
    { id: 'sup-1', name: 'Apex MicroFab', tier: 'TIER_1', region: 'DE', riskRating: 78, backupSupplierId: 'sup-2' },
    { id: 'sup-2', name: 'Nordic Precision', tier: 'TIER_1', region: 'SE', riskRating: 20 },
  ],
  lots: [
    {
      id: 'lot-402',
      lotCode: 'LOT-2026-402B',
      partNumber: 'SNS-880',
      partName: 'Optical Flow Sensor',
      supplierId: 'sup-1',
      status: 'QUARANTINED',
      unitCount: 400,
      unitCostUsd: 120,
    },
  ],
  assemblies: [
    {
      id: 'asm-1',
      name: 'CardioPulse Monitor Gen4',
      productLine: 'MedTech ICU',
      regulatedStandard: 'FDA_21_CFR_820',
      slaPenaltyPerDayUsd: 15000,
      lotIds: ['lot-402'],
    },
  ],
  artifacts: [
    { id: 'art-jira', kind: 'JIRA_ISSUE', externalKey: 'CAPA-101', title: 'Sensor drift in ICU lot' },
    { id: 'art-sop', kind: 'CONFLUENCE_SOP', externalKey: 'SOP-8D', title: 'FDA 8D Containment SOP' },
    { id: 'art-goal', kind: 'ATLASSIAN_GOAL', externalKey: 'GOAL-Q4', title: 'Zero Field Recalls Q4' },
  ],
  edges: [
    { sourceId: 'sup-1', targetId: 'lot-402', relation: 'SUPPLIES' },
    { sourceId: 'lot-402', targetId: 'asm-1', relation: 'INSTALLED_IN' },
    { sourceId: 'lot-402', targetId: 'art-jira', relation: 'TRACKED_IN_JIRA' },
    { sourceId: 'asm-1', targetId: 'art-sop', relation: 'GOVERNED_BY_SOP' },
    { sourceId: 'asm-1', targetId: 'art-goal', relation: 'BLOCKS_GOAL' },
  ],
};

test('computeBlastRadius traverses bounded graph and scores FDA impact', () => {
  const result = computeBlastRadius(SAMPLE_INPUT);
  assert.equal(result.affectedLots.length, 1);
  assert.equal(result.affectedAssemblies.length, 1);
  assert.equal(result.affectedArtifacts.length, 3);
  assert.equal(result.unitsAtRisk, 400);
  assert.equal(result.recommendedAction, 'IMMEDIATE_QUARANTINE_AND_8D_CAPA');
  assert.equal(result.actionPriority, 'HIGH');
  assert.equal(result.fdaRecallClass, 'CLASS_I');
  assert.ok(result.rippleIndex > 0);
  assert.equal(result.truncated, false);
  assert.ok(result.containmentRiskScore >= 60);
});

test('simulateMitigation compares immediate reroute vs delayed recall', () => {
  const baseline = computeBlastRadius(SAMPLE_INPUT);
  const reroute = simulateMitigation(baseline, SAMPLE_INPUT.lots, SAMPLE_INPUT.suppliers, {
    scenario: 'REROUTE_BACKUP',
    targetLotId: 'lot-402',
  });
  const delayed = simulateMitigation(baseline, SAMPLE_INPUT.lots, SAMPLE_INPUT.suppliers, {
    scenario: 'DELAYED_RECALL',
    targetLotId: 'lot-402',
  });
  assert.equal(reroute.backupSupplierName, 'Nordic Precision');
  assert.equal(reroute.recommendedDisposition, 'RETURN_TO_VENDOR_SCAR');
  assert.equal(reroute.capacityCoveragePct, 100);
  assert.ok(reroute.savingsUsd > 0);
  assert.ok(delayed.savingsUsd < 0);
});

test('rankUnloadedSme prioritizes low Jira workload and strong domain match', () => {
  const ranked = rankUnloadedSme([
    { accountId: 'u1', displayName: 'Overloaded Lead', teamName: 'Quality', activeJiraCount: 14, domainMatchScore: 38 },
    { accountId: 'u2', displayName: 'Available SME', teamName: 'Quality', activeJiraCount: 2, domainMatchScore: 35 },
  ]);
  assert.equal(ranked[0].accountId, 'u2');
  assert.ok(ranked[0].suitabilityScore > ranked[1].suitabilityScore);
});

test('validation rejects malformed Jira keys and invalid statuses', () => {
  assert.equal(assertJiraIssueKey('CAPA-101'), 'CAPA-101');
  assert.throws(() => assertJiraIssueKey('bad key; DROP TABLE'), ValidationError);
  assert.equal(assertLotStatus('QUARANTINED'), 'QUARANTINED');
  assert.throws(() => assertLotStatus('UNKNOWN'), ValidationError);
});

test('computeBlastRadius respects maxHops = 1 and single-source ripple penalty', () => {
  const shallow = computeBlastRadius({ ...SAMPLE_INPUT, maxHops: 1 });
  assert.equal(shallow.affectedArtifacts.filter((a) => a.kind === 'ATLASSIAN_GOAL').length, 0);
  assert.equal(shallow.affectedAssemblies.length, 1);

  const singleSourceSuppliers = [{ ...SAMPLE_INPUT.suppliers[0], backupSupplierId: undefined }];
  const singleSourceRes = computeBlastRadius({ ...SAMPLE_INPUT, suppliers: singleSourceSuppliers });
  const backupRes = computeBlastRadius(SAMPLE_INPUT);
  assert.ok(singleSourceRes.rippleIndex > backupRes.rippleIndex);

  const simNoBackup = simulateMitigation(singleSourceRes, SAMPLE_INPUT.lots, singleSourceSuppliers, {
    scenario: 'REROUTE_BACKUP',
    targetLotId: 'lot-402',
  });
  assert.equal(simNoBackup.capacityCoveragePct, 0);
  assert.equal(simNoBackup.backupSupplierName, undefined);

  const delayed14 = simulateMitigation(backupRes, SAMPLE_INPUT.lots, SAMPLE_INPUT.suppliers, {
    scenario: 'DELAYED_RECALL',
    targetLotId: 'lot-402',
    delayDays: 14,
  });
  const delayed7 = simulateMitigation(backupRes, SAMPLE_INPUT.lots, SAMPLE_INPUT.suppliers, {
    scenario: 'DELAYED_RECALL',
    targetLotId: 'lot-402',
    delayDays: 7,
  });
  assert.ok(delayed14.simulatedExposureUsd > delayed7.simulatedExposureUsd);

  const siblings = findSiblingExposedLots(SAMPLE_INPUT.lots[0], [
    ...SAMPLE_INPUT.lots,
    { ...SAMPLE_INPUT.lots[0], id: 'lot-sib-fw', lotCode: 'LOT-FW', supplierId: 'sup-2', firmwareVersion: 'fw-1', status: 'AT_RISK' },
    { ...SAMPLE_INPUT.lots[0], id: 'lot-sib-sup', lotCode: 'LOT-SUP', supplierId: 'sup-1', status: 'CLEARED' },
  ]);
  assert.equal(siblings.length, 1);
  assert.equal(siblings[0].matchReason, 'SHARED_SUPPLIER');
});
