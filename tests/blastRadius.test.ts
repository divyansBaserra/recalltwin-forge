import test from 'node:test';
import assert from 'node:assert/strict';
import { computeBlastRadius, findSiblingExposedLots, rankUnloadedSme, simulateMitigation } from '../src/domain/blastRadius';
import { computeExposureCurve } from '../src/domain/reliabilityEngine';
import { assertJiraIssueKey, assertLotStatus, ValidationError } from '../src/domain/validation';
import { BlastRadiusInput } from '../src/domain/types';

const SAMPLE_INPUT: BlastRadiusInput = {
  rootId: 'lot-402',
  suppliers: [
    { id: 'sup-1', name: 'Keller Sensorik GmbH', tier: 'TIER_1', region: 'DE', riskRating: 78, backupSupplierId: 'sup-2' },
    { id: 'sup-2', name: 'Bergman Electronics AB', tier: 'TIER_1', region: 'SE', riskRating: 20 },
  ],
  lots: [
    {
      id: 'lot-402',
      lotCode: 'LOT-2026-402B',
      partNumber: 'PRS-410',
      partName: 'MEMS Pressure Transducer (0-10 kPa)',
      supplierId: 'sup-1',
      status: 'QUARANTINED',
      unitCount: 400,
      unitCostUsd: 120,
    },
  ],
  assemblies: [
    {
      id: 'asm-1',
      name: 'ICU Patient Monitor PM-400',
      productLine: 'Critical Care Monitoring',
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
  assert.equal(reroute.backupSupplierName, 'Bergman Electronics AB');
  assert.equal(reroute.recommendedDisposition, 'RETURN_TO_VENDOR_SCAR');
  assert.equal(reroute.capacityCoveragePct, 100);
  assert.ok(reroute.savingsUsd > 0);
  assert.ok(delayed.savingsUsd < 0);

  const curve = computeExposureCurve(SAMPLE_INPUT.lots[0], baseline, SAMPLE_INPUT.suppliers, 100);
  const day7Point = curve.find((p) => p.day === 7);
  assert.ok(day7Point);
  assert.equal(reroute.simulatedExposureUsd, day7Point.rerouteUsd);
  assert.equal(delayed.simulatedExposureUsd, day7Point.delayedUsd);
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

test('computePrecisionRecallTelemetry derives bounded FMEA RPN, Weibull curve, and readiness gates', () => {
  const { computePrecisionRecallTelemetry } = require('../src/domain/reliabilityEngine');
  const blast = computeBlastRadius(SAMPLE_INPUT);
  const augmented = {
    ...SAMPLE_INPUT,
    lots: [
      { ...SAMPLE_INPUT.lots[0], firmwareVersion: 'fw-2.1' },
      { ...SAMPLE_INPUT.lots[0], id: 'lot-sib', lotCode: 'LOT-2026-409A', firmwareVersion: 'fw-2.1', status: 'AT_RISK' as const },
    ],
  };
  const telemetry = computePrecisionRecallTelemetry(augmented.lots[0], augmented, blast, {
    hasDossierEvent: true,
    hasAssignedSme: true,
  });

  assert.equal(telemetry.fmea.severityScore, 10);
  assert.ok(telemetry.fmea.rpn >= 40 && telemetry.fmea.rpn <= 1000);
  assert.ok(telemetry.fmea.bufferHours >= 6 && telemetry.fmea.bufferHours <= 360);
  assert.equal(telemetry.exposureCurve.length, 6);
  assert.ok(telemetry.exposureCurve[5].delayedUsd > telemetry.exposureCurve[0].delayedUsd);
  assert.ok(telemetry.exposureCurve[5].rerouteUsd < telemetry.exposureCurve[5].delayedUsd);
  assert.equal(telemetry.readinessPct, 100);
  assert.equal(telemetry.siblingCorrelations.length, 1);
  assert.ok(telemetry.siblingCorrelations[0].contaminationProbabilityPct >= 80);

  const singleSourceSuppliers = [{ ...SAMPLE_INPUT.suppliers[0], backupSupplierId: undefined }];
  const noBackupTelemetry = computePrecisionRecallTelemetry(
    augmented.lots[0],
    { ...augmented, suppliers: singleSourceSuppliers },
    blast,
  );
  assert.equal(noBackupTelemetry.fmea.hasQualifiedBackup, false);
  assert.equal(noBackupTelemetry.fmea.spofRiskPct, 96);
  assert.ok(noBackupTelemetry.readinessPct < 100);
  assert.ok(telemetry.breakevenDelayDay >= 0 && telemetry.breakevenDelayDay <= 30);

  const partialScope = simulateMitigation(blast, augmented.lots, augmented.suppliers, {
    scenario: 'REROUTE_BACKUP',
    targetLotId: 'lot-402',
    containmentScopePct: 25,
  });
  const fullScope = simulateMitigation(blast, augmented.lots, augmented.suppliers, {
    scenario: 'REROUTE_BACKUP',
    targetLotId: 'lot-402',
    containmentScopePct: 100,
  });
  assert.ok(partialScope.simulatedExposureUsd < fullScope.simulatedExposureUsd);

  // Directed BFS must NOT contaminate a CLEARED sibling lot that shares a downstream assembly with a QUARANTINED lot
  const isolatedClearedGraph: BlastRadiusInput = {
    rootId: 'lot-cleared',
    suppliers: [
      { id: 'sup-shared', name: 'Shared Fab', tier: 'TIER_1', region: 'DE', riskRating: 50 },
    ],
    lots: [
      { ...SAMPLE_INPUT.lots[0], id: 'lot-cleared', lotCode: 'LOT-CLR', supplierId: 'sup-shared', status: 'CLEARED' },
      { ...SAMPLE_INPUT.lots[0], id: 'lot-bad', lotCode: 'LOT-BAD', supplierId: 'sup-shared', status: 'QUARANTINED' },
    ],
    assemblies: [
      { ...SAMPLE_INPUT.assemblies[0], id: 'asm-shared', lotIds: ['lot-cleared', 'lot-bad'] },
    ],
    artifacts: [],
    edges: [
      { sourceId: 'sup-shared', targetId: 'lot-cleared', relation: 'SUPPLIES' },
      { sourceId: 'sup-shared', targetId: 'lot-bad', relation: 'SUPPLIES' },
      { sourceId: 'lot-cleared', targetId: 'asm-shared', relation: 'INSTALLED_IN' },
      { sourceId: 'lot-bad', targetId: 'asm-shared', relation: 'INSTALLED_IN' },
    ],
  };
  const clearedBlast = computeBlastRadius(isolatedClearedGraph);
  assert.equal(clearedBlast.affectedLots.length, 1);
  assert.equal(clearedBlast.affectedLots[0].id, 'lot-cleared');
  assert.equal(clearedBlast.affectedLots.some((l) => l.status === 'QUARANTINED'), false);

  // NaN containmentScopePct must fall back safely rather than producing NaN dollars
  const nanScope = simulateMitigation(blast, augmented.lots, augmented.suppliers, {
    scenario: 'REROUTE_BACKUP',
    targetLotId: 'lot-402',
    containmentScopePct: Number.NaN,
  });
  assert.equal(Number.isFinite(nanScope.simulatedExposureUsd), true);
});
