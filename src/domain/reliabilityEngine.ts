import {
  AuditReadinessItem,
  BlastRadiusInput,
  BlastRadiusResult,
  ComponentLot,
  ExposureCurvePoint,
  FmeaTelemetry,
  PrecisionRecallTelemetry,
  SiblingCorrelation,
  Supplier,
} from './types';

const CURVE_HORIZONS_DAYS = [0, 3, 7, 14, 21, 30] as const;
const MAX_CORRELATED_LOTS = 40;

function clampInt(value: number, min: number, max: number): number {
  if (!Number.isFinite(value)) return min;
  return Math.max(min, Math.min(max, Math.round(value)));
}

function findBackupSupplier(
  lot: ComponentLot,
  suppliers: Supplier[],
): { primary?: Supplier; backup?: Supplier } {
  const primary = suppliers.find((s) => s.id === lot.supplierId);
  const backup = primary?.backupSupplierId
    ? suppliers.find((s) => s.id === primary.backupSupplierId)
    : undefined;
  return { primary, backup };
}

export function computeFmeaTelemetry(
  lot: ComponentLot,
  blast: BlastRadiusResult,
  suppliers: Supplier[],
): FmeaTelemetry {
  const hasCriticalStd = blast.affectedAssemblies.some(
    (a) => a.regulatedStandard === 'FDA_21_CFR_820' || a.regulatedStandard === 'AS9100',
  );
  const hasAutoStd = blast.affectedAssemblies.some((a) => a.regulatedStandard === 'ISO_26262');

  const severityBase = hasCriticalStd ? 9 : hasAutoStd ? 8 : 5;
  const severityScore = clampInt(severityBase + (lot.status === 'QUARANTINED' ? 1 : 0), 1, 10);

  const { primary, backup } = findBackupSupplier(lot, suppliers);
  const riskRating = primary?.riskRating ?? 50;
  const occurrenceScore = clampInt(Math.ceil(riskRating / 12) + (lot.status === 'QUARANTINED' ? 1 : 0), 1, 10);

  const hasConfluenceSop = blast.affectedArtifacts.some((a) => a.kind === 'CONFLUENCE_SOP');
  const hasJiraGate = blast.affectedArtifacts.some((a) => a.kind === 'JIRA_ISSUE');
  let detection = 7;
  if (lot.firmwareVersion) detection -= 2;
  if (hasConfluenceSop) detection -= 2;
  if (hasJiraGate) detection -= 1;
  if (!hasConfluenceSop && !hasJiraGate) detection += 1;
  const detectionScore = clampInt(detection, 2, 10);

  const backupCapacity = backup?.maxWeeklyCapacityUnits ?? 500;
  const capacityShortfallUnits = backup ? Math.max(0, lot.unitCount - backupCapacity) : lot.unitCount;
  const coverageRatio = backup ? Math.min(1, backupCapacity / Math.max(1, lot.unitCount)) : 0;
  const spofRiskPct = backup ? clampInt((1 - coverageRatio * 0.85) * 100, 8, 92) : 96;
  const bufferDays = backup ? Math.max(0.5, (backupCapacity / 7) / Math.max(1, lot.unitCount / 14)) : 0.75;

  return {
    severityScore,
    occurrenceScore,
    detectionScore,
    rpn: severityScore * occurrenceScore * detectionScore,
    spofRiskPct,
    hasQualifiedBackup: Boolean(backup),
    bufferHours: clampInt(bufferDays * 24, 6, 360),
    capacityShortfallUnits,
  };
}

export function computeExposureCurve(
  lot: ComponentLot,
  blast: BlastRadiusResult,
  suppliers: Supplier[],
  containmentScopePct = 100,
): ExposureCurvePoint[] {
  const { backup } = findBackupSupplier(lot, suppliers);
  const backupCapacity = backup?.maxWeeklyCapacityUnits ?? 500;
  const coveragePct = backup ? Math.min(100, Math.round((backupCapacity / Math.max(1, lot.unitCount)) * 100)) : 0;
  const shortfallFactor = Math.max(0, 100 - coveragePct) / 100;
  const rerouteBaseFactor = backup ? 0.24 + shortfallFactor * 0.2 : 0.38;
  const lotValue = lot.unitCount * lot.unitCostUsd;
  const baseline = Math.max(1, blast.estimatedRecallCostUsd);
  const scopeScale = clampInt(containmentScopePct, 10, 100) / 100;
  const containedMultiplier = 0.15 + 0.85 * scopeScale;

  return CURVE_HORIZONS_DAYS.map((day) => {
    const escapeRatio = day === 0 ? 0 : 1 - Math.exp(-Math.pow(day / 14, 1.35));
    const componentScrapUsd = Math.round(lotValue * scopeScale * (0.35 + 0.65 * escapeRatio));
    const wipLineHoldUsd = Math.round(blast.dailySlaExposureUsd * Math.min(day, 12) * 0.45);
    const fieldEscapeUsd = Math.round(baseline * 1.45 * escapeRatio);
    const delayedUsd = Math.round(baseline * 0.6 + wipLineHoldUsd + fieldEscapeUsd + lotValue * 0.4);
    const quarantineUsd = Math.round(
      (baseline * 0.42 + blast.dailySlaExposureUsd * Math.min(day, 4) * 0.25) * containedMultiplier,
    );
    const rerouteUsd = Math.round(
      (baseline * rerouteBaseFactor + blast.dailySlaExposureUsd * Math.min(day, 2) * 0.15) * containedMultiplier,
    );

    return {
      day,
      rerouteUsd,
      quarantineUsd,
      delayedUsd,
      componentScrapUsd,
      wipLineHoldUsd,
      fieldEscapeUsd,
    };
  });
}

export function computeAuditReadiness(
  lot: ComponentLot,
  blast: BlastRadiusResult,
  hasDossierEvent: boolean,
  hasAssignedSme: boolean,
  fmea: FmeaTelemetry,
): { readinessPct: number; items: AuditReadinessItem[] } {
  const hasJira = blast.affectedArtifacts.some((a) => a.kind === 'JIRA_ISSUE');
  const hasSop = blast.affectedArtifacts.some((a) => a.kind === 'CONFLUENCE_SOP') || hasDossierEvent;
  const contained = lot.status === 'QUARANTINED' || lot.status === 'CLEARED';

  const items: AuditReadinessItem[] = [
    {
      gate: 'D1',
      label: 'Containment Owner Assigned',
      passed: hasAssignedSme,
      remediation: 'Assign lowest-load SME via Teamwork Graph.',
    },
    {
      gate: 'D2',
      label: 'Jira CAPA Release Gate Linked',
      passed: hasJira,
      remediation: 'Link or spawn 8D Jira tasks to lock release clearance.',
    },
    {
      gate: 'D3',
      label: 'Lot Containment Disposition Set',
      passed: contained,
      remediation: 'Set explicit QUARANTINED hold or CLEARED sign-off.',
    },
    {
      gate: 'D4-D8',
      label: 'Confluence 8D Dossier Published',
      passed: hasSop,
      remediation: 'Publish signed 8D Containment Dossier to Confluence.',
    },
    {
      gate: 'SCAR',
      label: 'Qualified Backup Coverage',
      passed: fmea.hasQualifiedBackup && fmea.capacityShortfallUnits === 0,
      remediation: 'Qualify secondary supplier capacity or reduce batch exposure.',
    },
  ];

  const passedCount = items.filter((item) => item.passed).length;
  return {
    readinessPct: Math.round((passedCount / items.length) * 100),
    items,
  };
}

export function correlateSiblingContamination(
  targetLot: ComponentLot,
  dataset: BlastRadiusInput,
): SiblingCorrelation[] {
  const targetAssemblies = new Set(
    dataset.assemblies.filter((a) => a.lotIds.includes(targetLot.id)).map((a) => a.id),
  );
  const results: SiblingCorrelation[] = [];

  for (const candidate of dataset.lots.slice(0, MAX_CORRELATED_LOTS)) {
    if (candidate.id === targetLot.id) continue;
    const sameFirmware = Boolean(
      targetLot.firmwareVersion &&
        candidate.firmwareVersion &&
        candidate.firmwareVersion === targetLot.firmwareVersion,
    );
    const sameSupplier = candidate.supplierId === targetLot.supplierId;
    const sharedAsm = dataset.assemblies.some(
      (a) => targetAssemblies.has(a.id) && a.lotIds.includes(candidate.id),
    );
    if (!sameFirmware && !sameSupplier && !sharedAsm) continue;

    const signals: string[] = [];
    let prob = 22;
    if (sameFirmware) {
      prob += 46;
      signals.push(`Firmware ${candidate.firmwareVersion}`);
    }
    if (sameSupplier) {
      prob += 22;
      signals.push('Same Foundry');
    }
    if (sharedAsm) {
      prob += 14;
      signals.push('Shared Assembly');
    }
    if (targetLot.status === 'QUARANTINED') {
      prob += 6;
    }

    const matchReason: SiblingCorrelation['matchReason'] = sameFirmware
      ? 'SHARED_FIRMWARE'
      : sameSupplier
        ? 'SAME_FOUNDRY'
        : 'SHARED_ASSEMBLY';

    results.push({
      lotId: candidate.id,
      lotCode: candidate.lotCode,
      partName: candidate.partName,
      status: candidate.status,
      matchReason,
      contaminationProbabilityPct: clampInt(prob, 20, 96),
      sharedSignals: signals,
    });
  }

  results.sort((a, b) => b.contaminationProbabilityPct - a.contaminationProbabilityPct);
  return results;
}

export function computePrecisionRecallTelemetry(
  lot: ComponentLot,
  dataset: BlastRadiusInput,
  blast: BlastRadiusResult,
  options: { hasDossierEvent?: boolean; hasAssignedSme?: boolean; containmentScopePct?: number } = {},
): PrecisionRecallTelemetry {
  const fmea = computeFmeaTelemetry(lot, blast, dataset.suppliers);
  const exposureCurve = computeExposureCurve(
    lot,
    blast,
    dataset.suppliers,
    options.containmentScopePct ?? 100,
  );
  const escalationPoint = exposureCurve.find((pt) => pt.delayedUsd >= pt.quarantineUsd * 1.75);
  const breakevenDelayDay = escalationPoint ? escalationPoint.day : 3;
  const readiness = computeAuditReadiness(
    lot,
    blast,
    Boolean(options.hasDossierEvent),
    Boolean(options.hasAssignedSme),
    fmea,
  );
  const siblingCorrelations = correlateSiblingContamination(lot, dataset);

  return {
    lotId: lot.id,
    lotCode: lot.lotCode,
    fmea,
    exposureCurve,
    breakevenDelayDay,
    readinessPct: readiness.readinessPct,
    readinessItems: readiness.items,
    siblingCorrelations,
  };
}
