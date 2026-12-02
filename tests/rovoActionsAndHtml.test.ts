import test from 'node:test';
import assert from 'node:assert/strict';
import {
  publishCapaDossierAction,
  setLotQuarantineAction,
  simulateQuarantineAction,
  traceLotBlastRadiusAction,
} from '../src/handlers/rovoActions';
import { buildDossierStorageHtml } from '../src/services/atlassianSync';
import { buildTwgLotDocumentPayload } from '../src/services/twgService';
import { BlastRadiusResult, ComponentLot } from '../src/domain/types';

test('mutating Rovo actions fail closed without authenticated principal accountId', async () => {
  const quarantineRes = await setLotQuarantineAction({
    input: { lotId: 'lot-402', status: 'QUARANTINED', reason: 'Field drift' },
    context: {},
  });
  assert.equal(quarantineRes.success, false);
  assert.match(quarantineRes.message, /accountId is required/i);

  const dossierRes = await publishCapaDossierAction({
    input: { lotId: 'lot-402' },
    context: {},
  });
  assert.equal(dossierRes.success, false);
  assert.match(dossierRes.message, /accountId is required/i);
});

test('read Rovo actions reject invalid targetId and unknown simulation scenarios', async () => {
  const traceRes = await traceLotBlastRadiusAction({
    input: { targetId: 'lot-402; DROP TABLE rt_suppliers;' },
  });
  assert.equal(traceRes.success, false);
  assert.match(traceRes.message, /Validation failed/i);

  const simRes = await simulateQuarantineAction({
    input: { lotId: 'lot-402', scenario: 'INVALID_MODE' },
  });
  assert.equal(simRes.success, false);
  assert.match(simRes.message, /Validation failed/i);
});

test('buildDossierStorageHtml escapes HTML/XSS payloads in Confluence storage output', () => {
  const lot: ComponentLot = {
    id: 'lot-xss',
    lotCode: '<script>alert(1)</script>',
    partNumber: 'P-1',
    partName: 'Sensor "X" & Y',
    supplierId: 'sup-1',
    status: 'QUARANTINED',
    unitCount: 10,
    unitCostUsd: 50,
  };
  const blast: BlastRadiusResult = {
    rootId: 'lot-xss',
    affectedLots: [lot],
    affectedAssemblies: [
      {
        id: 'asm-1',
        name: '<img src=x onerror=alert(1)>',
        productLine: 'ICU',
        regulatedStandard: 'FDA_21_CFR_820',
        slaPenaltyPerDayUsd: 1000,
        lotIds: ['lot-xss'],
      },
    ],
    affectedArtifacts: [],
    containmentRiskScore: 90,
    actionPriority: 'HIGH',
    fdaRecallClass: 'CLASS_I',
    rippleIndex: 3.5,
    unitsAtRisk: 10,
    dailySlaExposureUsd: 1000,
    estimatedRecallCostUsd: 3500,
    recommendedAction: 'IMMEDIATE_QUARANTINE_AND_8D_CAPA',
    graphNodes: [],
    graphEdges: [],
    truncated: false,
  };

  const html = buildDossierStorageHtml(lot, blast);
  assert.equal(html.includes('<script>'), false);
  assert.equal(html.includes('<img'), false);
  assert.ok(html.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));
  assert.ok(html.includes('Class I (High)'));
  assert.ok(html.includes('FDA 21 CFR 820 (MedTech)'));
  assert.ok(html.includes('HIGH'));

  const htmlWithTelemetry = buildDossierStorageHtml(lot, blast, {
    lotId: lot.id,
    lotCode: lot.lotCode,
    fmea: {
      severityScore: 10,
      occurrenceScore: 7,
      detectionScore: 4,
      rpn: 280,
      spofRiskPct: 35,
      hasQualifiedBackup: true,
      bufferHours: 48,
      capacityShortfallUnits: 0,
    },
    exposureCurve: [],
    breakevenDelayDay: 3,
    readinessPct: 80,
    readinessItems: [],
    siblingCorrelations: [],
  });
  assert.ok(htmlWithTelemetry.includes('AIAG-VDA FMEA'));
  assert.ok(htmlWithTelemetry.includes('280'));
  assert.ok(htmlWithTelemetry.includes('48 hrs'));
});

test('matchLotMentionInText matches lotCode or partNumber case-insensitively', () => {
  const { matchLotMentionInText } = require('../src/domain/blastRadius');
  const lots = [
    {
      id: 'lot-402',
      lotCode: 'LOT-2026-402B',
      partNumber: 'HV-FET-900',
      partName: 'Silicon Carbide MOSFET',
      supplierId: 'sup-1',
      status: 'QUARANTINED',
      quantityProduced: 1000,
      unitCostUsd: 12,
      fdaClass: 'CLASS_I',
      isoAsil: 'ASIL_D',
    },
  ];
  assert.equal(matchLotMentionInText('Containment gate for lot-2026-402b burn-in', lots)?.id, 'lot-402');
  assert.equal(matchLotMentionInText('Inspect hv-fet-900 yield drift', lots)?.id, 'lot-402');
  assert.equal(matchLotMentionInText('Reject substring HV-FET-9000X false match', lots), null);
  assert.equal(matchLotMentionInText('Unrelated UI typography update', lots), null);
  assert.equal(matchLotMentionInText('', lots), null);

  const { assertNonEmptyText, ValidationError: ValErr } = require('../src/domain/validation');
  assert.throws(() => assertNonEmptyText('\u0000\u0001\u0007', 'reason', 100), ValErr);
});

test('buildTwgLotDocumentPayload constructs deep Jira URLs and lineage metadata', () => {
  const lot: ComponentLot = {
    id: 'lot-402',
    lotCode: 'LOT-2026-402B',
    partNumber: 'PRS-410',
    partName: 'MEMS Pressure Transducer (0-10 kPa)',
    supplierId: 'sup-apex',
    status: 'QUARANTINED',
    unitCount: 420,
    unitCostUsd: 145,
  };
  const payload = buildTwgLotDocumentPayload(lot, 'https://example.atlassian.net', {
    suppliers: [{ id: 'sup-apex', name: 'Keller Sensorik GmbH', tier: 'TIER_1', region: 'Stuttgart, DE', riskRating: 82 }],
    assemblies: [
      {
        id: 'asm-cardio',
        name: 'ICU Patient Monitor PM-400',
        productLine: 'Critical Care Monitoring',
        regulatedStandard: 'FDA_21_CFR_820',
        slaPenaltyPerDayUsd: 18500,
        lotIds: ['lot-402'],
      },
    ],
    artifacts: [
      { id: 'art-jira-1', kind: 'JIRA_ISSUE', externalKey: 'KAN-12', title: 'Recall Hold', url: '/browse/KAN-12' },
    ],
    edges: [{ sourceId: 'lot-402', targetId: 'art-jira-1', relation: 'TRACKED_IN_JIRA' }],
  });
  assert.equal(payload.id, 'recalltwin-lot-402');
  assert.equal(payload.url, 'https://example.atlassian.net/browse/KAN-12');
  assert.ok(payload.contentText.includes('Keller Sensorik GmbH'));
  assert.ok(payload.contentText.includes('ICU Patient Monitor PM-400'));
  assert.ok(payload.contentText.includes('KAN-12'));
});
