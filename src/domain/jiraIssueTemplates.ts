import { ComponentLot, LotStatus } from './types';

export interface JiraTaskTemplate {
  title: string;
  description: string;
}

export interface PackageLabelInput {
  lotCode: string;
  partNumber?: string;
  partName?: string;
  firmwareVersion?: string | null;
  packageName?: string | null;
  namespace?: string | null;
  versionString?: string | null;
}

const STATUS_LABELS: Record<LotStatus, string> = {
  QUARANTINED: 'On hold',
  AT_RISK: 'At risk',
  CLEARED: 'Cleared',
};

function titleCasePackageToken(rawName: string): string {
  const trimmed = rawName.trim();
  if (!trimmed) return trimmed;
  if (trimmed.startsWith('@') || trimmed.includes('/') || trimmed.includes(' ')) {
    return trimmed;
  }
  if (/^[a-z][a-z0-9._-]*$/.test(trimmed)) {
    return trimmed.charAt(0).toUpperCase() + trimmed.slice(1);
  }
  return trimmed;
}

/**
 * Formats a plain human-readable package display name for Jira summaries.
 */
export function formatJiraPackageLabel(input: PackageLabelInput): string {
  let rawName = '';
  if (input.packageName) {
    rawName = input.namespace ? `${input.namespace}/${input.packageName}` : input.packageName;
  } else if (input.partNumber?.trim().startsWith('@')) {
    rawName = input.partNumber.trim();
  } else if (input.partName) {
    const ecoMatch = input.partName.match(/^[a-z0-9._-]+:(.+?)(?:@([^@/\s]+))?$/i);
    if (ecoMatch?.[1]) {
      rawName = ecoMatch[1];
    } else if (input.partName.trim() !== input.lotCode) {
      rawName = input.partName.trim();
    } else {
      rawName = input.partNumber ?? input.lotCode;
    }
  } else {
    rawName = input.partNumber || input.lotCode;
  }

  const baseName = titleCasePackageToken(rawName || input.lotCode);
  const version = (input.versionString ?? input.firmwareVersion ?? '').trim();
  if (version && !baseName.includes(version)) {
    return `${baseName} ${version}`.slice(0, 140);
  }
  return baseName.slice(0, 140);
}

export function formatJiraGateStatus(status: LotStatus): string {
  return STATUS_LABELS[status] ?? status;
}

export interface PackageTrackingTaskParams {
  lotCode: string;
  partNumber: string;
  partName: string;
  firmwareVersion?: string | null;
  packageName?: string | null;
  namespace?: string | null;
  versionString?: string | null;
  status: LotStatus;
  unitCount: number;
  sourceName?: string;
  serviceNames?: ReadonlyArray<string>;
  purl?: string | null;
  note?: string;
}

/**
 * Builds the single Jira tracking Task created during manual package registration or demo seeding.
 */
export function buildPackageTrackingTaskTemplate(params: PackageTrackingTaskParams): JiraTaskTemplate {
  const pkgLabel = formatJiraPackageLabel(params);
  const statusLabel = formatJiraGateStatus(params.status);
  const services = (params.serviceNames ?? []).map((s) => s.trim()).filter(Boolean);
  const serviceText = services.length > 0 ? services.slice(0, 3).join(', ') : 'any linked services';
  const deploymentWord = params.unitCount === 1 ? 'deployment' : 'deployments';
  const title =
    params.status === 'QUARANTINED'
      ? `Review release hold for ${pkgLabel}`
      : `Review release gate for ${pkgLabel}`;

  const actionLine =
    params.status === 'QUARANTINED'
      ? `What needs to be done: Keep ${pkgLabel} on hold and review exposure across ${serviceText} (${params.unitCount} tracked ${deploymentWord}).`
      : `What needs to be done: Review ${pkgLabel} (${statusLabel}) and verify impact across ${serviceText} (${params.unitCount} tracked ${deploymentWord}).`;

  const whyLine =
    'Why it matters: Linking this package in Jira allows RecallTwin to evaluate release readiness before affected work is shipped.';

  const doneLine =
    params.status === 'QUARANTINED'
      ? 'Done when: Affected services are updated or mitigated and a reviewer updates the RecallTwin gate status with a clear reason.'
      : 'Done when: Source verification and service impact are checked and the RecallTwin gate status is confirmed as Cleared (or placed On hold).';

  const traceParts = [`Release ID: ${params.lotCode}`];
  if (params.sourceName?.trim()) {
    traceParts.push(`Source: ${params.sourceName.trim()}`);
  }
  if (params.purl?.trim()) {
    traceParts.push(`PURL: ${params.purl.trim()}`);
  }
  const lines = [actionLine, '', whyLine, '', doneLine, '', `Traceability: ${traceParts.join(' · ')}`];
  if (params.note?.trim()) {
    lines.push(`Context: ${params.note.trim()}`);
  }

  return {
    title: title.slice(0, 200),
    description: lines.join('\n').slice(0, 1800),
  };
}

export interface RemediationTasksParams {
  lot: ComponentLot;
  supplierName?: string;
  backupSupplierName?: string;
  affectedServices?: ReadonlyArray<string>;
  relatedPackageCount?: number;
}

/**
 * Builds the three Jira remediation Tasks spawned by RecallTwin without assuming unconfirmed infrastructure.
 */
export function buildRemediationTaskTemplates(params: RemediationTasksParams): JiraTaskTemplate[] {
  const { lot } = params;
  const pkgLabel = formatJiraPackageLabel(lot);
  const services = (params.affectedServices ?? []).map((s) => s.trim()).filter(Boolean);
  const serviceText = services.length > 0 ? services.slice(0, 3).join(', ') : 'affected services';
  const sourceText = params.supplierName?.trim() || 'the recorded source';
  const backupName = params.backupSupplierName?.trim();
  const relatedCount = Math.max(0, params.relatedPackageCount ?? 0);
  const deploymentWord = lot.unitCount === 1 ? 'deployment' : 'deployments';
  const isHeld = lot.status === 'QUARANTINED';

  const holdTask: JiraTaskTemplate = {
    title: (isHeld ? `Maintain release hold for ${pkgLabel}` : `Evaluate release hold for ${pkgLabel}`).slice(0, 200),
    description: [
      isHeld
        ? `What needs to be done: Keep ${pkgLabel} on hold until ${serviceText} (${lot.unitCount} tracked ${deploymentWord}) no longer depend on this affected release.`
        : `What needs to be done: Confirm whether ${pkgLabel} should be placed on release hold while ${serviceText} (${lot.unitCount} tracked ${deploymentWord}) are reviewed.`,
      '',
      'Why it matters: Uncontained packages keep Jira release checks blocked or expose downstream services to known risk.',
      '',
      'Done when: All affected services are confirmed and the RecallTwin gate decision is recorded with a reason.',
      '',
      `Traceability: Release ID: ${lot.lotCode}`,
    ]
      .join('\n')
      .slice(0, 1800),
  };

  const reviewTask: JiraTaskTemplate = {
    title: `Verify vulnerabilities and source trust for ${pkgLabel}`.slice(0, 200),
    description: [
      `What needs to be done: Review vulnerability applicability and upstream trust from ${sourceText} for ${pkgLabel}${relatedCount > 0 ? `, and check ${relatedCount} related package(s) in this project sharing the same source or service` : ''}.`,
      '',
      'Why it matters: Confirms whether the reported risk applies to this version and catches related packages with shared exposure.',
      '',
      `Done when: Applicability decisions and triage notes are saved in RecallTwin Findings & Policy for ${lot.lotCode}.`,
      '',
      `Traceability: Release ID: ${lot.lotCode}${params.supplierName?.trim() ? ` · Source: ${params.supplierName.trim()}` : ''}`,
    ]
      .join('\n')
      .slice(0, 1800),
  };

  const remediateTask: JiraTaskTemplate = {
    title: (backupName
      ? `Switch ${pkgLabel} to ${backupName} or cleared version`
      : `Select cleared version or alternative source for ${pkgLabel}`
    ).slice(0, 200),
    description: [
      backupName
        ? `What needs to be done: Move ${serviceText} to a cleared version or approved package from ${backupName} (recorded backup source for ${sourceText}).`
        : `What needs to be done: Identify a cleared package version or verified alternative source to replace ${pkgLabel} for ${serviceText}.`,
      '',
      'Why it matters: Resolves the active risk with verified package evidence so release checks can pass cleanly.',
      '',
      'Done when: Replacement package data is recorded in RecallTwin and the linked Jira release check passes.',
      '',
      `Traceability: Release ID: ${lot.lotCode}${services.length > 0 ? ` · Services: ${serviceText}` : ''}`,
    ]
      .join('\n')
      .slice(0, 1800),
  };

  return [holdTask, reviewTask, remediateTask];
}
