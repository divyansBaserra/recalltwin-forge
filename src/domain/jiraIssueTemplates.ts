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
  AT_RISK: 'Needs review',
  CLEARED: 'Ready',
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
  const services = (params.serviceNames ?? []).map((s) => s.trim()).filter(Boolean);
  const serviceText = services.length > 0 ? services.slice(0, 3).join(', ') : 'linked services';
  const deploymentWord = params.unitCount === 1 ? 'deployment' : 'deployments';
  const sourceSuffix = params.sourceName?.trim() ? ` from ${params.sourceName.trim()}` : '';
  const title = `Release gate check for ${pkgLabel}`;

  let currentStatusLine: string;
  let nextActionLine: string;
  if (params.status === 'QUARANTINED') {
    currentStatusLine = `Current status: Manual hold is active across ${serviceText} (${params.unitCount} tracked ${deploymentWord}${sourceSuffix}).`;
    nextActionLine = 'Next action: Complete advisory review, choose a safe version, and lift the hold.';
  } else if (params.status === 'AT_RISK') {
    currentStatusLine = `Current status: Flagged for review across ${serviceText} (${params.unitCount} tracked ${deploymentWord}${sourceSuffix}).`;
    nextActionLine = 'Next action: Review advisories and upstream trust, then mark Ready or place On hold.';
  } else {
    currentStatusLine = `Current status: Marked ready across ${serviceText} (${params.unitCount} tracked ${deploymentWord}${sourceSuffix}).`;
    nextActionLine = 'Next action: Confirm downstream service sign-off before shipping.';
  }

  return {
    title: title.slice(0, 200),
    description: [`Package: ${pkgLabel}`, currentStatusLine, nextActionLine].join('\n').slice(0, 1800),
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
  const sourceText = params.supplierName?.trim() || 'the recorded registry';
  const backupName = params.backupSupplierName?.trim();
  const relatedCount = Math.max(0, params.relatedPackageCount ?? 0);
  const deploymentWord = lot.unitCount === 1 ? 'deployment' : 'deployments';
  const isHeld = lot.status === 'QUARANTINED';

  const holdTask: JiraTaskTemplate = {
    title: (isHeld ? `Review hold on ${pkgLabel}` : `Check hold scope for ${pkgLabel}`).slice(0, 200),
    description: [
      `Package: ${pkgLabel}`,
      isHeld
        ? `Current status: Manual hold is active across ${serviceText} (${lot.unitCount} tracked ${deploymentWord}).`
        : `Current status: Package needs hold review across ${serviceText} (${lot.unitCount} tracked ${deploymentWord}).`,
      isHeld
        ? 'Next action: Review active hold scope and confirm sign-off criteria.'
        : 'Next action: Decide whether affected services need a release hold during review.',
    ]
      .join('\n')
      .slice(0, 1800),
  };

  const reviewTask: JiraTaskTemplate = {
    title: `Audit ${pkgLabel} security advisories`.slice(0, 200),
    description: [
      `Package: ${pkgLabel}`,
      `Current status: Security advisories and source trust from ${sourceText} need review${relatedCount > 0 ? ` (${relatedCount} related package${relatedCount === 1 ? '' : 's'} share this source or service)` : ''}.`,
      'Next action: Check CVEs and record applicability decisions in Security & policy.',
    ]
      .join('\n')
      .slice(0, 1800),
  };

  const remediateTask: JiraTaskTemplate = {
    title: (backupName
      ? `Switch ${pkgLabel} to ${backupName} or safe version`
      : `Pick safe version for ${pkgLabel}`
    ).slice(0, 200),
    description: [
      `Package: ${pkgLabel}`,
      backupName
        ? `Current status: Waiting on replacement from ${backupName} (backup for ${sourceText}) or a safe version.`
        : 'Current status: Waiting on advisory audit to select a safe replacement version.',
      backupName
        ? `Next action: Move ${serviceText} to a safe version or approved package from ${backupName}.`
        : `Next action: Choose a safe ${pkgLabel} replacement and update the CycloneDX SBOM.`,
    ]
      .join('\n')
      .slice(0, 1800),
  };

  return [holdTask, reviewTask, remediateTask];
}
