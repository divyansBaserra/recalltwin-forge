import test from 'node:test';
import assert from 'node:assert/strict';
import {
  publishCapaDossierAction,
  setLotQuarantineAction,
  simulateQuarantineAction,
  traceLotBlastRadiusAction,
} from '../src/handlers/rovoActions';
import { buildDossierStorageHtml } from '../src/services/atlassianSync';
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
  assert.ok(html.includes('CLASS_I'));
  assert.ok(html.includes('HIGH'));
});
