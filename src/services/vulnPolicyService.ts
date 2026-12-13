import { kvs } from '@forge/kvs';
import {
  AdvisoryRecord,
  ApplicabilityStatus,
  FixProvenance,
  PackageFindingRecord,
  VulnerabilityGatePolicy,
  VulnerabilitySeverity,
} from '../domain/types';
import { normalizeProjectKey, ValidationError } from '../domain/validation';
import { listProjectFindingsForLots } from '../storage/repository';

const POLICY_KEY_PREFIX = 'policy:vulngate:';

const VALID_BLOCK_SEVERITIES = new Set<VulnerabilitySeverity>([
  'CRITICAL',
  'HIGH',
  'MEDIUM',
  'LOW',
  'INFO',
]);

export class CorruptVulnerabilityPolicyError extends ValidationError {
  readonly projectKey: string;

  constructor(projectKey: string, detail: string) {
    super(`Stored vulnerability gate policy for project ${projectKey} is corrupted or unsupported: ${detail}`);
    this.name = 'CorruptVulnerabilityPolicyError';
    this.projectKey = projectKey;
  }
}

export const DEFAULT_VULNERABILITY_GATE_POLICY: Readonly<VulnerabilityGatePolicy> = {
  mode: 'ADVISORY_WARNING',
  blockOnAffectedSeverities: ['CRITICAL', 'HIGH'],
  blockOnUnknownApplicability: false,
};

export interface SafeVulnerabilityPolicyRead {
  policy: VulnerabilityGatePolicy;
  policyCorrupt: boolean;
  policyError?: string;
}

export interface VulnerabilityGateFindingSummary {
  findingId: string;
  lotId: string;
  advisoryId: string;
  primaryId: string;
  severity: VulnerabilitySeverity;
  applicabilityStatus: ApplicabilityStatus;
  fixedVersion: string | null;
  fixProvenance: FixProvenance;
}

export interface VulnerabilityGateEvaluation {
  policy: VulnerabilityGatePolicy;
  policyCorrupt?: boolean;
  policyError?: string;
  findingsTruncated: boolean;
  findingsTruncationReason?: string;
  blocked: boolean;
  blockReason: string | null;
  warningSummary: string | null;
  blockedFindings: VulnerabilityGateFindingSummary[];
  warningFindings: VulnerabilityGateFindingSummary[];
  counts: {
    affected: number;
    unknown: number;
    fixed: number;
    notAffected: number;
  };
}

function assertStrictPolicyProjectKey(projectKey: string): string {
  if (typeof projectKey !== 'string' || !/^[A-Za-z][A-Za-z0-9_]{0,19}$/.test(projectKey.trim())) {
    throw new ValidationError('Valid non-GLOBAL Jira projectKey is required for vulnerability gate policy');
  }
  const normalized = normalizeProjectKey(projectKey);
  if (normalized === 'GLOBAL') {
    throw new ValidationError('Vulnerability gate policy cannot target GLOBAL scope');
  }
  return normalized;
}

export function normalizeVulnerabilityGatePolicyInput(raw: unknown): VulnerabilityGatePolicy {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new ValidationError('Vulnerability gate policy payload must be a JSON object');
  }
  const obj = raw as Record<string, unknown>;
  const mode = obj.mode;
  if (mode !== 'ADVISORY_WARNING' && mode !== 'ENFORCE_POLICY') {
    throw new ValidationError('policy.mode must be ADVISORY_WARNING or ENFORCE_POLICY');
  }

  let severities: VulnerabilitySeverity[] = [...DEFAULT_VULNERABILITY_GATE_POLICY.blockOnAffectedSeverities];
  if (obj.blockOnAffectedSeverities !== undefined) {
    if (!Array.isArray(obj.blockOnAffectedSeverities)) {
      throw new ValidationError('policy.blockOnAffectedSeverities must be an array');
    }
    const deduped = new Set<VulnerabilitySeverity>();
    for (const item of obj.blockOnAffectedSeverities) {
      if (typeof item !== 'string') {
        throw new ValidationError('Invalid severity value in policy.blockOnAffectedSeverities');
      }
      const upper = item.trim().toUpperCase() as VulnerabilitySeverity;
      if (!VALID_BLOCK_SEVERITIES.has(upper)) {
        throw new ValidationError(`Unsupported policy blocking severity: ${item}`);
      }
      deduped.add(upper);
    }
    severities = Array.from(deduped);
  }

  const blockOnUnknownApplicability =
    obj.blockOnUnknownApplicability === undefined
      ? false
      : typeof obj.blockOnUnknownApplicability === 'boolean'
        ? obj.blockOnUnknownApplicability
        : (() => {
            throw new ValidationError('policy.blockOnUnknownApplicability must be boolean');
          })();

  return {
    mode,
    blockOnAffectedSeverities: severities,
    blockOnUnknownApplicability,
  };
}

function defaultPolicyCopy(): VulnerabilityGatePolicy {
  return {
    mode: DEFAULT_VULNERABILITY_GATE_POLICY.mode,
    blockOnAffectedSeverities: [...DEFAULT_VULNERABILITY_GATE_POLICY.blockOnAffectedSeverities],
    blockOnUnknownApplicability: DEFAULT_VULNERABILITY_GATE_POLICY.blockOnUnknownApplicability,
  };
}

/**
 * Loads the project vulnerability gate policy strictly. If no record exists, defaults to
 * ADVISORY_WARNING; if a stored record exists and is malformed/unsupported, throws
 * CorruptVulnerabilityPolicyError so release gates fail closed instead of downgrading.
 */
export async function getVulnerabilityGatePolicy(projectKey: string): Promise<VulnerabilityGatePolicy> {
  const scope = assertStrictPolicyProjectKey(projectKey);
  let stored: unknown = null;
  try {
    stored = await kvs.get<unknown>(`${POLICY_KEY_PREFIX}${scope}`);
  } catch (err) {
    if (err instanceof TypeError && err.message.includes('__forge_fetch__')) {
      return defaultPolicyCopy();
    }
    throw err;
  }
  if (stored === null || stored === undefined) {
    return defaultPolicyCopy();
  }
  if (typeof stored !== 'object' || Array.isArray(stored)) {
    throw new CorruptVulnerabilityPolicyError(scope, 'stored KVS policy value is not a JSON object');
  }
  try {
    return normalizeVulnerabilityGatePolicyInput(stored);
  } catch (err) {
    const detail = err instanceof Error ? err.message : 'invalid policy schema';
    throw new CorruptVulnerabilityPolicyError(scope, detail);
  }
}

/**
 * Non-gating policy reader for ordinary dashboard and blast-radius read operations.
 * Surfacing policyCorrupt allows engineers to inspect telemetry and repair corrupt policy
 * settings without hiding the failure or silently normalizing enforcement behavior.
 */
export async function readVulnerabilityGatePolicySafe(projectKey: string): Promise<SafeVulnerabilityPolicyRead> {
  try {
    const policy = await getVulnerabilityGatePolicy(projectKey);
    return { policy, policyCorrupt: false };
  } catch (err) {
    if (err instanceof CorruptVulnerabilityPolicyError) {
      return {
        policy: defaultPolicyCopy(),
        policyCorrupt: true,
        policyError: err.message,
      };
    }
    throw err;
  }
}

export async function setVulnerabilityGatePolicy(
  projectKey: string,
  policyInput: unknown,
): Promise<VulnerabilityGatePolicy> {
  const scope = assertStrictPolicyProjectKey(projectKey);
  const normalized = normalizeVulnerabilityGatePolicyInput(policyInput);
  await kvs.set(`${POLICY_KEY_PREFIX}${scope}`, normalized);
  return normalized;
}

function summarizeFinding(
  finding: PackageFindingRecord,
  advisory: AdvisoryRecord | undefined,
): VulnerabilityGateFindingSummary {
  return {
    findingId: finding.id,
    lotId: finding.lotId,
    advisoryId: finding.advisoryId,
    primaryId: advisory?.primaryId ?? finding.advisoryId,
    severity: advisory?.primarySeverity ?? 'UNKNOWN',
    applicabilityStatus: finding.applicabilityStatus,
    fixedVersion: finding.fixedVersion,
    fixProvenance: finding.fixProvenance,
  };
}

export async function evaluateLotsVulnerabilityPolicy(params: {
  projectKey: string;
  lotIds: ReadonlyArray<string>;
  policy?: VulnerabilityGatePolicy;
  failOpenOnCorruptPolicyReadOnly?: boolean;
}): Promise<VulnerabilityGateEvaluation> {
  const scope = normalizeProjectKey(params.projectKey);

  if (scope === 'GLOBAL' || params.lotIds.length === 0) {
    return {
      policy: params.policy ?? defaultPolicyCopy(),
      findingsTruncated: false,
      blocked: false,
      blockReason: null,
      warningSummary: null,
      blockedFindings: [],
      warningFindings: [],
      counts: { affected: 0, unknown: 0, fixed: 0, notAffected: 0 },
    };
  }

  let policy: VulnerabilityGatePolicy;
  let policyCorrupt = false;
  let policyError: string | undefined;
  if (params.policy) {
    policy = params.policy;
  } else if (params.failOpenOnCorruptPolicyReadOnly) {
    const safeRead = await readVulnerabilityGatePolicySafe(scope);
    policy = safeRead.policy;
    policyCorrupt = safeRead.policyCorrupt;
    policyError = safeRead.policyError;
  } else {
    policy = await getVulnerabilityGatePolicy(scope);
  }

  const findingsResult = await listProjectFindingsForLots(params.lotIds, scope);
  const { findings, advisoriesById, truncated: findingsTruncated, truncationReason: findingsTruncationReason } =
    findingsResult;

  const counts = { affected: 0, unknown: 0, fixed: 0, notAffected: 0 };
  const blockedFindings: VulnerabilityGateFindingSummary[] = [];
  const warningFindings: VulnerabilityGateFindingSummary[] = [];
  const blockSet = new Set(policy.blockOnAffectedSeverities);

  for (const finding of findings) {
    if (finding.applicabilityStatus === 'AFFECTED') counts.affected += 1;
    else if (finding.applicabilityStatus === 'UNKNOWN') counts.unknown += 1;
    else if (finding.applicabilityStatus === 'FIXED') counts.fixed += 1;
    else if (finding.applicabilityStatus === 'NOT_AFFECTED') counts.notAffected += 1;

    // Never block on NOT_AFFECTED or FIXED applicability states.
    if (finding.applicabilityStatus === 'NOT_AFFECTED' || finding.applicabilityStatus === 'FIXED') {
      continue;
    }

    const summary = summarizeFinding(finding, advisoriesById.get(finding.advisoryId));
    if (finding.applicabilityStatus === 'AFFECTED') {
      if (!policyCorrupt && policy.mode === 'ENFORCE_POLICY' && blockSet.has(summary.severity)) {
        blockedFindings.push(summary);
      } else {
        warningFindings.push(summary);
      }
      continue;
    }

    if (finding.applicabilityStatus === 'UNKNOWN') {
      if (!policyCorrupt && policy.mode === 'ENFORCE_POLICY' && policy.blockOnUnknownApplicability) {
        blockedFindings.push(summary);
      } else {
        warningFindings.push(summary);
      }
    }
  }

  const blockedByTruncation = !policyCorrupt && policy.mode === 'ENFORCE_POLICY' && findingsTruncated;
  const blocked = blockedFindings.length > 0 || blockedByTruncation;
  const findingReason =
    blockedFindings.length > 0
      ? blockedFindings
          .slice(0, 3)
          .map((f) => `${f.primaryId} (${f.severity}/${f.applicabilityStatus})`)
          .join(', ')
      : null;
  const blockReason = blocked
    ? [
        findingReason,
        blockedByTruncation
          ? `finding lookup truncated (${findingsTruncationReason ?? 'query limit reached'})`
          : null,
      ]
        .filter((x): x is string => Boolean(x))
        .join('; ')
    : null;
  const warningParts = [
    warningFindings.length > 0
      ? warningFindings
          .slice(0, 3)
          .map((f) => `${f.primaryId} (${f.severity}/${f.applicabilityStatus})`)
          .join(', ')
      : null,
    findingsTruncated && !blockedByTruncation
      ? `findings query truncated (${findingsTruncationReason ?? 'query limit reached'})`
      : null,
  ].filter((x): x is string => Boolean(x));
  const warningSummary = warningParts.length > 0 ? warningParts.join('; ') : null;

  return {
    policy,
    ...(policyCorrupt ? { policyCorrupt, policyError } : {}),
    findingsTruncated,
    ...(findingsTruncationReason ? { findingsTruncationReason } : {}),
    blocked,
    blockReason,
    warningSummary,
    blockedFindings,
    warningFindings,
    counts,
  };
}
