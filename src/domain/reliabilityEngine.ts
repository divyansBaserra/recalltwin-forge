import { computeScenarioCostsAtDay } from './blastRadius';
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
    (a) =>
      a.regulatedStandard === 'PCI_DSS_4_0' ||
      a.regulatedStandard === 'ISO_27001' ||
      a.regulatedStandard === 'FDA_21_CFR_820' ||
      a.regulatedStandard === 'AS9100',
  );
  const hasAutoStd = blast.affectedAssemblies.some(
    (a) => a.regulatedStandard === 'SOC2_TYPE_II' || a.regulatedStandard === 'ISO_26262',
  );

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
  return CURVE_HORIZONS_DAYS.map((day) => {
    const snapshot = computeScenarioCostsAtDay(blast, lot, suppliers, day, containmentScopePct);
    return {
      day,
      rerouteUsd: snapshot.rerouteUsd,
      quarantineUsd: snapshot.quarantineUsd,
      delayedUsd: snapshot.delayedUsd,
      componentScrapUsd: snapshot.componentScrapUsd,
      wipLineHoldUsd: snapshot.wipLineHoldUsd,
      fieldEscapeUsd: snapshot.fieldEscapeUsd,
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
      label: 'Owner Assigned',
      passed: hasAssignedSme,
      remediation: 'Assign the least-busy engineer under Teamwork Graph.',
    },
    {
      gate: 'D2',
      label: 'Jira Gate Linked',
      passed: hasJira,
      remediation: 'Link or create follow-up Jira tasks to block unsafe release.',
    },
    {
      gate: 'D3',
      label: 'Hold Status Decided',
      passed: contained,
      remediation: 'Set lot status to Quarantined or Cleared.',
    },
    {
      gate: 'D4-D8',
      label: 'Confluence Report Published',
      passed: hasSop,
      remediation: 'Publish the signed recall report to Confluence.',
    },
    {
      gate: 'SCAR',
      label: 'Backup Supply Verified',
      passed: fmea.hasQualifiedBackup && fmea.capacityShortfallUnits === 0,
      remediation: 'Verify secondary supplier capacity covers affected units.',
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
      signals.push('Same Registry');
    }
    if (sharedAsm) {
      prob += 14;
      signals.push('Shared Service');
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
