import type {
  ComponentLot,
  PackageIdentityRecord,
  SiblingCorrelation,
  Supplier,
} from '../types';

const ACTION_LABELS: Record<string, string> = {
  IMMEDIATE_QUARANTINE_AND_8D_CAPA: 'Keep release on hold and assign follow-up tasks',
  ENGINEERING_HOLD_AND_SUPPLIER_AUDIT: 'Place on hold and verify package source',
  MONITOR_WITH_CONFLUENCE_TRACE: 'Monitor release and keep summary updated',
};

const DISPOSITION_LABELS: Record<string, string> = {
  RETURN_TO_VENDOR_SCAR: 'Use verified backup source',
  HOLD_PENDING_MRB: 'Hold deployments for review',
  REWORK: 'Update to cleared version',
  SCRAP: 'Remove affected release',
};

const STANDARD_LABELS: Record<string, string> = {
  PCI_DSS_4_0: 'PCI-DSS 4.0',
  SOC2_TYPE_II: 'SOC 2 Type II',
  ISO_27001: 'ISO 27001',
  FDA_21_CFR_820: 'FDA 21 CFR 820',
  ISO_26262: 'ISO 26262',
  AS9100: 'AS9100',
};

const FDA_CLASS_LABELS: Record<string, string> = {
  CLASS_I: 'SEV-1 (Critical)',
  CLASS_II: 'SEV-2 (High)',
  CLASS_III: 'SEV-3 (Moderate)',
};

const STATUS_LABELS: Record<string, string> = {
  QUARANTINED: 'On hold',
  AT_RISK: 'Needs review',
  CLEARED: 'Ready',
};

const AUDIT_LABELS: Record<string, string> = {
  LOT_REGISTERED: 'Added package release',
  LOT_QUARANTINED: 'Placed on hold',
  STATUS_QUARANTINED: 'Placed on hold',
  STATUS_AT_RISK: 'Flagged for review',
  STATUS_CLEARED: 'Marked ready',
  DOSSIER_PUBLISHED: 'Published report',
  SME_ASSIGNED: 'Assigned owner',
  JIRA_LINKED: 'Linked Jira issue',
  JIRA_ISSUE_LINKED: 'Linked Jira issue',
  CAPA_PLAN_SPAWNED: 'Created Jira tasks',
  QUARANTINE_HOLD_INITIATED: 'Placed on hold',
  IQC_WATCH_ALERT: 'Flagged related release',
  SBOM_INGESTED: 'Imported SBOM',
  WORKFLOW_GATE_PASSED: 'Passed release check',
  WORKFLOW_GATE_BLOCKED: 'Blocked release check',
  CASCADE_HOLD: 'Placed related releases on hold',
  TWG_OBJECT_SYNC: 'Updated Teamwork Graph',
  FINDING_TRIAGE_UPDATED: 'Updated finding status',
  VULNERABILITY_POLICY_UPDATED: 'Saved release policy',
};

function titleFallback(raw: string): string {
  return raw
    .split('_')
    .filter(Boolean)
    .map((w) => w.charAt(0).toUpperCase() + w.slice(1).toLowerCase())
    .join(' ');
}

export function formatRecommendedAction(code: string): string {
  return ACTION_LABELS[code] ?? titleFallback(code);
}

export function formatDisposition(code: string): string {
  return DISPOSITION_LABELS[code] ?? titleFallback(code);
}

export function formatStandard(code: string): string {
  return STANDARD_LABELS[code] ?? code.replace(/_/g, ' ');
}

const IMPACT_TIER_LABELS: Record<string, string> = {
  CLASS_I: 'Tier 1 (Critical)',
  CLASS_II: 'Tier 2 (High)',
  CLASS_III: 'Tier 3 (Moderate)',
};

const EVIDENCE_SOURCE_LABELS: Record<string, string> = {
  CYCLONEDX_VULNERABILITIES: 'CycloneDX advisory',
  MANUAL_TRIAGE: 'Manual triage',
};

const MATCH_CONFIDENCE_LABELS: Record<string, string> = {
  EXACT_PURL_VERSION: 'Exact version match',
  RANGE_EVALUATED: 'Version range check',
  VEX_STATEMENT: 'VEX statement',
  UNVERIFIED: 'Unverified match',
};

const REGISTRY_TRUST_LABELS: Record<string, string> = {
  VERIFIED_PUBLIC: 'Verified public registry',
  CLAIMED_PUBLIC: 'Claimed public origin',
  CLAIMED_PRIVATE: 'Claimed private registry',
  UNKNOWN: 'Unknown provenance',
};

const APPLICABILITY_LABELS: Record<string, string> = {
  AFFECTED: 'Affected',
  NOT_AFFECTED: 'Not Affected',
  FIXED: 'Fixed',
  UNKNOWN: 'Unknown Applicability',
};

const VULN_SEVERITY_LABELS: Record<string, string> = {
  CRITICAL: 'Critical',
  HIGH: 'High',
  MEDIUM: 'Medium',
  LOW: 'Low',
  INFO: 'Info',
  NONE: 'None',
  UNKNOWN: 'Unknown',
};

export function formatFdaClass(code: string): string {
  return FDA_CLASS_LABELS[code] ?? titleFallback(code);
}

export function formatImpactTier(code: string): string {
  return IMPACT_TIER_LABELS[code] ?? titleFallback(code);
}

export function formatEvidenceSource(code: string): string {
  return EVIDENCE_SOURCE_LABELS[code] ?? titleFallback(code);
}

export function formatMatchConfidence(code: string): string {
  return MATCH_CONFIDENCE_LABELS[code] ?? titleFallback(code);
}

export function formatRegistryTrust(code?: string | null): string {
  if (!code) return 'Unknown provenance';
  return REGISTRY_TRUST_LABELS[code] ?? titleFallback(code);
}

export function formatApplicabilityStatus(code?: string | null): string {
  if (!code) return 'Unknown Applicability';
  return APPLICABILITY_LABELS[code] ?? titleFallback(code);
}

export function formatVulnerabilitySeverity(code?: string | null): string {
  if (!code) return 'Unknown';
  return VULN_SEVERITY_LABELS[code] ?? titleFallback(code);
}

export function formatLotStatus(code: string): string {
  return STATUS_LABELS[code] ?? titleFallback(code);
}

const ARTIFACT_KIND_LABELS: Record<string, string> = {
  JIRA_ISSUE: 'Jira Incident',
  CONFLUENCE_SOP: 'Confluence Runbook',
  ATLASSIAN_GOAL: 'Atlassian Goal',
};

const NODE_CATEGORY_LABELS: Record<string, string> = {
  SUPPLIER: 'Registry',
  LOT: 'Package Release',
  ASSEMBLY: 'Service',
  JIRA_ISSUE: 'Jira Incident',
  CONFLUENCE_SOP: 'Confluence Runbook',
  ATLASSIAN_GOAL: 'Atlassian Goal',
};

export function formatAuditAction(code: string): string {
  return AUDIT_LABELS[code] ?? titleFallback(code);
}

export function formatArtifactKind(code: string): string {
  return ARTIFACT_KIND_LABELS[code] ?? titleFallback(code);
}

export function formatNodeCategory(code: string): string {
  return NODE_CATEGORY_LABELS[code] ?? titleFallback(code);
}

const ANALYSIS_STATE_LABELS: Record<string, string> = {
  resolved: 'Resolved',
  resolved_with_pedigree: 'Resolved (verified)',
  exploitable: 'Exploitable',
  in_triage: 'Under review',
  false_positive: 'False positive',
  not_affected: 'Not affected',
};

export function formatAnalysisState(code?: string | null): string {
  if (!code) return '';
  return ANALYSIS_STATE_LABELS[code.toLowerCase()] ?? titleFallback(code);
}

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

export interface PackageParts {
  baseName: string;
  version: string;
  ecosystem: string;
}

export function formatPackageParts(
  lot?: Pick<ComponentLot, 'lotCode' | 'partNumber' | 'partName' | 'firmwareVersion'> | null,
  identity?: Pick<PackageIdentityRecord, 'ecosystem' | 'namespace' | 'packageName' | 'versionString'> | null,
): PackageParts {
  if (!lot && !identity) {
    return { baseName: 'Unknown package', version: '', ecosystem: 'unknown' };
  }

  let rawName = '';
  let ecoVersion = '';
  if (identity?.packageName) {
    rawName = identity.namespace ? `${identity.namespace}/${identity.packageName}` : identity.packageName;
  } else if (lot?.partName) {
    const ecoMatch = lot.partName.match(/^[a-z0-9._-]+:(.+?)(?:@([^@/\s]+))?$/i);
    if (ecoMatch?.[1]) {
      rawName = ecoMatch[1];
      ecoVersion = ecoMatch[2] ?? '';
    } else if (lot.partName.trim() !== lot.lotCode) {
      rawName = lot.partName.trim();
    } else {
      rawName = lot.partNumber;
    }
  } else if (lot) {
    rawName = lot.partNumber || lot.lotCode;
  }

  const version = (identity?.versionString ?? lot?.firmwareVersion ?? ecoVersion ?? '').trim();
  let cleanedName = rawName.trim() || 'Package';
  if (version && cleanedName.endsWith(`@${version}`)) {
    cleanedName = cleanedName.slice(0, -(version.length + 1));
  } else if (version && cleanedName.endsWith(` ${version}`)) {
    cleanedName = cleanedName.slice(0, -(version.length + 1));
  }

  const baseName = titleCasePackageToken(cleanedName);
  const ecosystem = (identity?.ecosystem || lot?.partName?.match(/^([a-z0-9._-]+):/i)?.[1] || 'npm').toLowerCase();
  return { baseName, version, ecosystem };
}

export function formatPackageDisplayName(
  lot?: Pick<ComponentLot, 'lotCode' | 'partNumber' | 'partName' | 'firmwareVersion'> | null,
  identity?: Pick<PackageIdentityRecord, 'ecosystem' | 'namespace' | 'packageName' | 'versionString'> | null,
): string {
  if (!lot && !identity) return 'Unknown package';
  const { baseName, version } = formatPackageParts(lot, identity);
  if (version && !baseName.includes(version)) {
    return `${baseName} ${version}`;
  }
  return baseName;
}

export function looksLikeInternalIdentifier(value?: string | null): boolean {
  if (!value) return false;
  const trimmed = value.trim();
  if (!trimmed) return false;
  return (
    /^\d{4,}:[a-z0-9-]+$/i.test(trimmed) ||
    /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(trimmed) ||
    /^(lot|sbom|art|asm|sup|adv|fnd)-[a-z0-9-]+$/i.test(trimmed) ||
    /^CDX-[A-Z0-9-]+-[A-F0-9]{6,}$/i.test(trimmed)
  );
}

export interface ActorPresentation {
  displayName: string;
  initials: string;
  isSystem: boolean;
}

function initialsForName(name: string): string {
  const parts = name.trim().split(/[\s._-]+/).filter(Boolean);
  if (parts.length === 0) return '?';
  if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase();
  return `${parts[0][0]}${parts[parts.length - 1][0]}`.toUpperCase();
}

export function buildActorNameMap(params: {
  rankedSmes?: ReadonlyArray<{ accountId: string; displayName: string }>;
  artifacts?: ReadonlyArray<{ ownerAccountId?: string; ownerName?: string }>;
}): Map<string, string> {
  const map = new Map<string, string>();
  for (const sme of params.rankedSmes ?? []) {
    if (sme.accountId && sme.displayName && !looksLikeInternalIdentifier(sme.displayName)) {
      map.set(sme.accountId.trim(), sme.displayName.trim());
    }
  }
  for (const art of params.artifacts ?? []) {
    if (art.ownerAccountId && art.ownerName && !looksLikeInternalIdentifier(art.ownerName)) {
      map.set(art.ownerAccountId.trim(), art.ownerName.trim());
    }
  }
  return map;
}

export function resolveActorDisplay(
  rawActor?: string | null,
  actorMap?: ReadonlyMap<string, string>,
  detailHint?: string | null,
): ActorPresentation {
  const trimmed = (rawActor ?? '').trim();
  const upper = trimmed.toUpperCase();

  if (!trimmed || upper === 'SYSTEM' || upper === 'AUTOMATED' || upper === 'SBOM') {
    const isWebhook = (detailHint ?? '').toLowerCase().includes('webhook');
    return {
      displayName: isWebhook ? 'System (Webhook)' : 'System',
      initials: 'SY',
      isSystem: true,
    };
  }
  if (upper.includes('WEBHOOK')) {
    return { displayName: 'System (Webhook)', initials: 'SY', isSystem: true };
  }

  const mapped = actorMap?.get(trimmed);
  if (mapped) {
    return { displayName: mapped, initials: initialsForName(mapped), isSystem: false };
  }

  if (detailHint) {
    const assignedMatch = detailHint.match(/Assigned\s+(.+?)\s+to\s+[A-Z][A-Z0-9_]{1,15}-\d+/i);
    if (assignedMatch?.[1] && !looksLikeInternalIdentifier(assignedMatch[1])) {
      const name = assignedMatch[1].trim();
      return { displayName: name, initials: initialsForName(name), isSystem: false };
    }
  }

  if (looksLikeInternalIdentifier(trimmed)) {
    return { displayName: 'Jira User', initials: 'JU', isSystem: false };
  }

  return { displayName: trimmed, initials: initialsForName(trimmed), isSystem: false };
}

export function sanitizeAuditDetailText(
  detail: string,
  lots: ReadonlyArray<Pick<ComponentLot, 'id' | 'lotCode' | 'partNumber' | 'partName' | 'firmwareVersion'>>,
  identityByLotId: ReadonlyMap<string, Pick<PackageIdentityRecord, 'ecosystem' | 'namespace' | 'packageName' | 'versionString'>>,
  sbomLabelsById?: ReadonlyMap<string, string>,
): string {
  let clean = detail.trim();
  for (const lot of lots) {
    const display = formatPackageDisplayName(lot, identityByLotId.get(lot.id));
    if (lot.id && clean.includes(lot.id)) {
      clean = clean.split(lot.id).join(display);
    }
    if (lot.lotCode && clean.includes(lot.lotCode)) {
      clean = clean.split(lot.lotCode).join(display);
    }
  }
  if (sbomLabelsById) {
    for (const [sbomId, label] of sbomLabelsById.entries()) {
      if (sbomId && clean.includes(sbomId)) {
        clean = clean.split(sbomId).join(label);
      }
    }
  }
  clean = clean
    .replace(/\bSbom\s+Cyclonedx\s+Ingested\s*\((\d+)\s+components?,\s*\d+\s+dependency edges?\)/gi, (_m, n) => `Imported SBOM (${n} ${Number(n) === 1 ? 'package' : 'packages'})`)
    .replace(/\bIngested\s+CycloneDX\s+[^\s(]+(?:\s+SBOM)?\s*\(?(\d+)\s+(?:components?|packages?)(?:,\s*\d+\s+(?:dependency\s+)?(?:edges?|links?|security advisories))?\)?/gi, (_m, n) => `Imported SBOM (${n} ${Number(n) === 1 ? 'package' : 'packages'})`)
    .replace(/\bCDX-[A-Z0-9-]+-[A-F0-9]{6,}\b/gi, 'package release')
    .replace(/\b(lot|sbom|art|asm|sup|adv|fnd)-[a-z0-9-]{6,}\b/gi, 'record')
    .replace(/\b\d{4,}:[a-z0-9-]{8,}\b/gi, 'team member');
  return clean;
}

export function formatSbomFilename(
  doc: { id: string; specVersion: string; bomVersion: number },
  components?: ReadonlyArray<{ sbomId: string; lotId: string }>,
  lotsById?: ReadonlyMap<string, Pick<ComponentLot, 'lotCode' | 'partNumber' | 'partName' | 'firmwareVersion'>>,
  identityByLotId?: ReadonlyMap<string, Pick<PackageIdentityRecord, 'ecosystem' | 'namespace' | 'packageName' | 'versionString'>>,
): string {
  const pkgSlugs: string[] = [];
  for (const comp of components ?? []) {
    if (comp.sbomId !== doc.id) continue;
    const lot = lotsById?.get(comp.lotId);
    const idRec = identityByLotId?.get(comp.lotId);
    const raw = (idRec?.packageName ?? lot?.partNumber ?? '')
      .toLowerCase()
      .replace(/^@[^/]+\//, '')
      .replace(/[^a-z0-9]+/g, '-')
      .replace(/^-+|-+$/g, '');
    if (raw && !pkgSlugs.includes(raw)) {
      pkgSlugs.push(raw);
    }
    if (pkgSlugs.length >= 2) break;
  }
  if (pkgSlugs.length > 0) {
    return `sbom-${pkgSlugs.join('-')}.json`;
  }
  return `sbom-cyclonedx-${doc.specVersion}-v${doc.bomVersion}.json`;
}

export function formatPackageVersion(
  lot?: Pick<ComponentLot, 'firmwareVersion'> | null,
  identity?: Pick<PackageIdentityRecord, 'versionString'> | null,
): string {
  return (identity?.versionString ?? lot?.firmwareVersion ?? '').trim() || 'Not specified';
}

export function formatPackageRegistryLabel(
  identity?: Pick<PackageIdentityRecord, 'ecosystem' | 'registryOrigin'> | null,
  supplier?: Pick<Supplier, 'name'> | null,
): string {
  if (identity?.ecosystem && identity.ecosystem !== 'unknown') {
    return identity.ecosystem;
  }
  if (supplier?.name) {
    return supplier.name;
  }
  if (identity?.registryOrigin && identity.registryOrigin !== 'UNSPECIFIED') {
    return identity.registryOrigin;
  }
  return 'Not specified';
}

export function formatSourceVerification(
  identity?: Pick<PackageIdentityRecord, 'registryTrust' | 'identityKind'> | null,
): { verified: boolean; label: string } {
  if (!identity || identity.registryTrust === 'UNKNOWN') {
    return { verified: false, label: 'Source not verified' };
  }
  if (identity.registryTrust === 'VERIFIED_PUBLIC') {
    return { verified: true, label: 'Source verified' };
  }
  if (identity.registryTrust === 'CLAIMED_PUBLIC') {
    return { verified: false, label: 'Source claimed (not verified)' };
  }
  return { verified: false, label: 'Private registry (not verified)' };
}

function formatSignalReason(signal: string): string {
  const trimmed = signal.trim();
  if (!trimmed) return '';
  if (trimmed === 'Same Registry') return 'same registry';
  if (trimmed === 'Shared Service') return 'shared service';
  if (trimmed.startsWith('Firmware ')) {
    return `same version ${trimmed.slice('Firmware '.length)}`;
  }
  return trimmed.toLowerCase();
}

export function formatCorrelationMatchText(
  correlation: Pick<SiblingCorrelation, 'contaminationProbabilityPct' | 'sharedSignals'>,
  packageDisplayName: string,
): string {
  const reasons = correlation.sharedSignals.map(formatSignalReason).filter(Boolean);
  const joinedReasons =
    reasons.length <= 1
      ? (reasons[0] ?? 'shared dependency relationship')
      : reasons.length === 2
        ? `${reasons[0]} and ${reasons[1]}`
        : `${reasons.slice(0, -1).join(', ')}, and ${reasons[reasons.length - 1]}`;
  return `${packageDisplayName} (${correlation.contaminationProbabilityPct}% relationship match — ${joinedReasons})`;
}

export function formatFriendlyTimestamp(iso?: string | null): string {
  if (!iso || !iso.trim()) return 'Unknown time';
  const parsed = new Date(iso);
  if (Number.isNaN(parsed.getTime())) return iso.trim();
  return parsed.toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
    hour: 'numeric',
    minute: '2-digit',
  });
}

const PLAIN_APPLICABILITY_LABELS: Record<string, string> = {
  AFFECTED: 'Affects this release',
  UNKNOWN: 'Needs applicability check',
  FIXED: 'Fixed in newer version',
  NOT_AFFECTED: 'Confirmed not affected',
};

export function describeApplicabilityPlain(code?: string | null): string {
  if (!code) return 'Needs applicability check';
  return PLAIN_APPLICABILITY_LABELS[code.toUpperCase()] ?? formatApplicabilityStatus(code);
}

const PLAIN_EVIDENCE_LABELS: Record<string, string> = {
  CYCLONEDX_VULNERABILITIES: 'Reported in package advisory',
  CYCLONEDX_AFFECTS: 'Reported in package advisory',
  VERSION_RANGE: 'Matched by package version range',
  MANUAL_TRIAGE: 'Reviewed by team',
  VEX_STATEMENT: 'Vendor advisory statement',
};

export function formatEvidenceSourcePlain(code?: string | null): string {
  if (!code) return 'Package check';
  return PLAIN_EVIDENCE_LABELS[code.toUpperCase()] ?? formatEvidenceSource(code);
}
