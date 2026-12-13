import {
  ApplicabilityStatus,
  CycloneDxAffectVersion,
  CycloneDxAnalysisState,
  FindingEvidenceSource,
  FixProvenance,
  MatchConfidence,
} from './types';

export interface ParsedSemver {
  major: number;
  minor: number;
  patch: number;
  prerelease: string[];
  raw: string;
}

export type VersRangeEvalOutcome = 'MATCH' | 'NO_MATCH' | 'UNSUPPORTED';

export interface ApplicabilityEvaluationResult {
  applicabilityStatus: ApplicabilityStatus;
  matchConfidence: MatchConfidence;
  evidenceSource: FindingEvidenceSource;
  fixedVersion: string | null;
  fixProvenance: FixProvenance;
  recommendedUpgrade: string | null;
}

const STRICT_SEMVER_ECOSYSTEMS = new Set(['npm', 'golang', 'cargo']);
const SEMVER_PATTERN =
  /^v?(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z.-]+)?$/;
const VERS_COMPARATOR_PATTERN = /^(<=|>=|<|>|=)(.+)$/;

/**
 * Parses strict SemVer 2.0.0 tuples (with optional leading 'v' only when permitted by ecosystem).
 * Returns null for ambiguous, non-semver, or malformed versions so unsupported semantics stay UNKNOWN.
 */
export function parseStrictSemver(rawVersion: string, allowLeadingV = false): ParsedSemver | null {
  if (typeof rawVersion !== 'string') {
    return null;
  }
  const trimmed = rawVersion.trim();
  if (!trimmed || trimmed.length > 128) {
    return null;
  }
  if (!allowLeadingV && (trimmed.startsWith('v') || trimmed.startsWith('V'))) {
    return null;
  }
  const match = SEMVER_PATTERN.exec(trimmed);
  if (!match) {
    return null;
  }
  const major = Number(match[1]);
  const minor = Number(match[2]);
  const patch = Number(match[3]);
  if (!Number.isSafeInteger(major) || !Number.isSafeInteger(minor) || !Number.isSafeInteger(patch)) {
    return null;
  }
  const prerelease = match[4] ? match[4].split('.') : [];
  for (const id of prerelease) {
    if (/^0\d+$/.test(id)) {
      return null;
    }
  }
  return { major, minor, patch, prerelease, raw: trimmed };
}

/**
 * Compares two strict SemVer 2.0.0 values (-1, 0, +1).
 */
export function compareSemver(a: ParsedSemver, b: ParsedSemver): -1 | 0 | 1 {
  if (a.major !== b.major) return a.major < b.major ? -1 : 1;
  if (a.minor !== b.minor) return a.minor < b.minor ? -1 : 1;
  if (a.patch !== b.patch) return a.patch < b.patch ? -1 : 1;

  const aPre = a.prerelease;
  const bPre = b.prerelease;
  if (aPre.length === 0 && bPre.length === 0) return 0;
  if (aPre.length === 0) return 1;
  if (bPre.length === 0) return -1;

  const len = Math.max(aPre.length, bPre.length);
  for (let i = 0; i < len; i += 1) {
    if (i >= aPre.length) return -1;
    if (i >= bPre.length) return 1;
    const x = aPre[i];
    const y = bPre[i];
    if (x === y) continue;
    const xNum = /^\d+$/.test(x);
    const yNum = /^\d+$/.test(y);
    if (xNum && yNum) {
      const xn = Number(x);
      const yn = Number(y);
      return xn < yn ? -1 : 1;
    }
    if (xNum !== yNum) {
      return xNum ? -1 : 1;
    }
    return x < y ? -1 : 1;
  }
  return 0;
}

/**
 * Ecosystem-aware exact version equality without fragile cross-ecosystem assumptions.
 */
export function exactVersionMatches(
  ecosystem: string,
  installedVersion: string | null,
  candidateVersion: string | null,
): boolean {
  if (!installedVersion || !candidateVersion) {
    return false;
  }
  const eco = ecosystem.trim().toLowerCase();
  const a = installedVersion.trim();
  const b = candidateVersion.trim();
  if (!a || !b) {
    return false;
  }
  if (eco === 'pypi') {
    return a.toLowerCase() === b.toLowerCase();
  }
  if (eco === 'oci') {
    return a.startsWith('sha256:') || b.startsWith('sha256:')
      ? a.toLowerCase() === b.toLowerCase()
      : a === b;
  }
  return a === b;
}

interface VersToken {
  op: '<=' | '>=' | '<' | '>' | '=';
  ver: ParsedSemver;
}

function satisfiesSingleConstraint(target: ParsedSemver, c: VersToken): boolean {
  const cmp = compareSemver(target, c.ver);
  if (c.op === '=') return cmp === 0;
  if (c.op === '<') return cmp < 0;
  if (c.op === '<=') return cmp <= 0;
  if (c.op === '>') return cmp > 0;
  return cmp >= 0;
}

function parseCanonicalVersTokens(
  ecosystem: string,
  rawRange: string | null,
): VersToken[] | null {
  if (!rawRange) {
    return null;
  }
  const eco = ecosystem.trim().toLowerCase();
  if (!STRICT_SEMVER_ECOSYSTEMS.has(eco)) {
    return null;
  }
  const trimmed = rawRange.trim();
  if (!trimmed.toLowerCase().startsWith('vers:')) {
    return null;
  }
  const slashIdx = trimmed.indexOf('/');
  if (slashIdx <= 5 || slashIdx === trimmed.length - 1) {
    return null;
  }
  const scheme = trimmed.slice(5, slashIdx).trim().toLowerCase();
  if (scheme !== eco) {
    return null;
  }

  const allowV = eco === 'golang';
  const body = trimmed.slice(slashIdx + 1).trim();
  if (!body || body === '*' || body.includes('!=') || body.includes(' ')) {
    return null;
  }
  const parts = body.split('|');
  if (parts.length > 32) {
    return null;
  }

  const tokens: VersToken[] = [];
  for (const rawPart of parts) {
    const part = rawPart.trim();
    if (!part) {
      return null;
    }
    const m = VERS_COMPARATOR_PATTERN.exec(part);
    if (!m) {
      return null;
    }
    const op = m[1] as VersToken['op'];
    const ver = parseStrictSemver(m[2], allowV);
    if (!ver) {
      return null;
    }
    tokens.push({ op, ver });
  }

  // Verify monotonically non-decreasing constraint order required by package-url/vers-spec.
  for (let i = 1; i < tokens.length; i += 1) {
    if (compareSemver(tokens[i - 1].ver, tokens[i].ver) > 0) {
      return null;
    }
  }
  return tokens;
}

/**
 * Evaluates a CycloneDX `vers:` range strictly for SemVer-native ecosystems (npm, golang, cargo).
 * Returns UNSUPPORTED for PyPI/Maven/NuGet/OCI, non-vers strings, exclusions (`!=`), wildcards,
 * non-ascending interval order, or prereleases where ordering/semantics are ambiguous.
 */
export function evaluateSupportedVersRange(
  ecosystem: string,
  installedVersion: string | null,
  rawRange: string | null,
): VersRangeEvalOutcome {
  if (!installedVersion || !rawRange) {
    return 'UNSUPPORTED';
  }
  const eco = ecosystem.trim().toLowerCase();
  if (!STRICT_SEMVER_ECOSYSTEMS.has(eco)) {
    return 'UNSUPPORTED';
  }
  const allowV = eco === 'golang';
  const target = parseStrictSemver(installedVersion, allowV);
  if (!target) {
    return 'UNSUPPORTED';
  }
  const tokens = parseCanonicalVersTokens(eco, rawRange);
  if (!tokens) {
    return 'UNSUPPORTED';
  }

  // Evaluate alternating intervals along the sorted version timeline.
  let idx = 0;
  while (idx < tokens.length) {
    const cur = tokens[idx];
    if (cur.op === '=') {
      if (satisfiesSingleConstraint(target, cur)) {
        return 'MATCH';
      }
      idx += 1;
      continue;
    }
    if (cur.op === '<' || cur.op === '<=') {
      if (satisfiesSingleConstraint(target, cur)) {
        return 'MATCH';
      }
      idx += 1;
      continue;
    }
    // Lower bound (> or >=): pair with immediate upper bound (< or <=) if one follows.
    const next = idx + 1 < tokens.length ? tokens[idx + 1] : undefined;
    if (next && (next.op === '<' || next.op === '<=')) {
      if (satisfiesSingleConstraint(target, cur) && satisfiesSingleConstraint(target, next)) {
        return 'MATCH';
      }
      idx += 2;
      continue;
    }
    if (next && (next.op === '>' || next.op === '>=' || next.op === '=')) {
      // Unclosed consecutive lower/equality constraint violates canonical vers interval pairing.
      return 'UNSUPPORTED';
    }
    if (satisfiesSingleConstraint(target, cur)) {
      return 'MATCH';
    }
    idx += 1;
  }

  return 'NO_MATCH';
}

function isCandidateStrictlyAfterRangeTokens(candSemver: ParsedSemver, tokens: readonly VersToken[]): boolean {
  for (const token of tokens) {
    const cmp = compareSemver(candSemver, token.ver);
    // Strict `< V` excludes V itself, so `cand >= V` is at or after the affected range.
    // All other bounds (`<=`, `=`, `>`, `>=`) require `cand > token.ver` to prove non-pre-bug upgrade order.
    if (token.op === '<') {
      if (cmp < 0) return false;
    } else if (cmp <= 0) {
      return false;
    }
  }
  return true;
}

function resolveVerifiedFixVersion(
  ecosystem: string,
  installedVersion: string | null,
  versions: readonly CycloneDxAffectVersion[],
): string | null {
  const eco = ecosystem.trim().toLowerCase();
  const allowV = eco === 'golang';
  const isStrictSemverEco = STRICT_SEMVER_ECOSYSTEMS.has(eco);

  const affectedExact = new Set<string>();
  const affectedSemvers: ParsedSemver[] = [];
  const affectedRanges: Array<{ raw: string; tokens: VersToken[] | null }> = [];
  let hasUnparseableAffected = false;

  for (const entry of versions) {
    if (entry.status !== 'affected') {
      continue;
    }
    if (entry.version && !entry.range) {
      const clean = entry.version.trim();
      affectedExact.add(eco === 'pypi' ? clean.toLowerCase() : clean);
      if (isStrictSemverEco) {
        const parsed = parseStrictSemver(clean, allowV);
        if (parsed) {
          affectedSemvers.push(parsed);
        } else {
          hasUnparseableAffected = true;
        }
      }
    } else if (entry.range) {
      const tokens = isStrictSemverEco ? parseCanonicalVersTokens(eco, entry.range) : null;
      if (isStrictSemverEco && !tokens) {
        hasUnparseableAffected = true;
      }
      affectedRanges.push({ raw: entry.range, tokens });
    } else {
      hasUnparseableAffected = true;
    }
  }

  const installedSemver =
    installedVersion && isStrictSemverEco
      ? parseStrictSemver(installedVersion, allowV)
      : null;

  // Non-null unparseable installed version cannot be safely ordered against fix candidates.
  if (isStrictSemverEco && installedVersion !== null && !installedSemver) {
    return null;
  }

  // Require positive affected evidence before claiming any verified fix version when installedVersion is absent.
  if (
    isStrictSemverEco &&
    !installedSemver &&
    (hasUnparseableAffected || (affectedSemvers.length === 0 && affectedRanges.length === 0))
  ) {
    return null;
  }

  // Never derive verified fixedVersion from a `vers:` range lower bound or prose recommendation.
  const exactFixCandidates: string[] = [];
  for (const entry of versions) {
    if (entry.status !== 'unaffected' || !entry.version || entry.range) {
      continue;
    }
    const clean = entry.version.trim();
    if (!clean || clean.length > 128) {
      continue;
    }
    const normKey = eco === 'pypi' ? clean.toLowerCase() : clean;
    if (affectedExact.has(normKey)) {
      continue;
    }
    // Require strict upgrade proof over installed version (or affected versions/ranges) so pre-vulnerability
    // versions are never surfaced as a verified fix upgrade.
    if (isStrictSemverEco) {
      const candSemver = parseStrictSemver(clean, allowV);
      if (!candSemver) {
        continue;
      }
      if (installedSemver && compareSemver(candSemver, installedSemver) <= 0) {
        continue;
      }
      if (
        affectedRanges.some(
          (r) => evaluateSupportedVersRange(eco, clean, r.raw) !== 'NO_MATCH',
        )
      ) {
        continue;
      }
      if (!installedSemver) {
        if (!affectedSemvers.every((a) => compareSemver(candSemver, a) > 0)) {
          continue;
        }
        if (
          affectedRanges.some(
            (r) => !r.tokens || !isCandidateStrictlyAfterRangeTokens(candSemver, r.tokens),
          )
        ) {
          continue;
        }
      }
    } else if (!installedVersion || exactVersionMatches(eco, installedVersion, clean)) {
      continue;
    } else if (affectedSemvers.length === 0) {
      // For non-semver ecosystems (pypi/maven/nuget/oci), an exact unaffected version cannot be safely ordered
      // offline without ecosystem version ordering; avoid guessing whether it is newer or older.
      continue;
    }
    if (!exactFixCandidates.includes(clean)) {
      exactFixCandidates.push(clean);
    }
  }

  return exactFixCandidates.length === 1 ? exactFixCandidates[0] : null;
}

/**
 * Evaluates CycloneDX vulnerability applicability and remediation separately without fabricating
 * clean states, auto-converting NOT_AFFECTED to FIXED, or guessing unsupported version ranges.
 */
export function evaluateCycloneDxPackageFinding(params: {
  ecosystem: string;
  installedVersion: string | null;
  versions: readonly CycloneDxAffectVersion[];
  analysisState: CycloneDxAnalysisState | null;
  recommendationText: string | null;
}): ApplicabilityEvaluationResult {
  const { ecosystem, installedVersion, versions, analysisState, recommendationText } = params;

  let matchedAffected = false;
  let matchedAffectedBy: MatchConfidence | null = null;
  let matchedUnaffected = false;
  let matchedUnaffectedBy: MatchConfidence | null = null;
  let hasIndeterminateEntry = false;

  for (const entry of versions) {
    if (entry.version && !entry.range) {
      if (!installedVersion) {
        hasIndeterminateEntry = true;
        continue;
      }
      if (exactVersionMatches(ecosystem, installedVersion, entry.version)) {
        if (entry.status === 'affected') {
          matchedAffected = true;
          matchedAffectedBy = 'EXACT_PURL_VERSION';
        } else if (entry.status === 'unaffected') {
          matchedUnaffected = true;
          matchedUnaffectedBy = 'EXACT_PURL_VERSION';
        } else {
          hasIndeterminateEntry = true;
        }
      }
    } else if (entry.range) {
      const outcome = evaluateSupportedVersRange(ecosystem, installedVersion, entry.range);
      if (outcome === 'UNSUPPORTED') {
        hasIndeterminateEntry = true;
      } else if (outcome === 'MATCH') {
        if (entry.status === 'affected') {
          matchedAffected = true;
          matchedAffectedBy = matchedAffectedBy ?? 'RANGE_EVALUATED';
        } else if (entry.status === 'unaffected') {
          matchedUnaffected = true;
          matchedUnaffectedBy = matchedUnaffectedBy ?? 'RANGE_EVALUATED';
        } else {
          hasIndeterminateEntry = true;
        }
      }
    } else {
      hasIndeterminateEntry = true;
    }
  }

  const verifiedFix = resolveVerifiedFixVersion(ecosystem, installedVersion, versions);
  const cleanRecommendation = recommendationText?.trim() ? recommendationText.trim().slice(0, 512) : null;
  const fixedVersion = verifiedFix;
  const fixProvenance: FixProvenance = verifiedFix
    ? 'VERIFIED_ADVISORY_FIELD'
    : cleanRecommendation
      ? 'UNVERIFIED_RECOMMENDATION'
      : 'NONE';

  const vexResolved = analysisState === 'resolved' || analysisState === 'resolved_with_pedigree';
  const vexNotAffected = analysisState === 'not_affected' || analysisState === 'false_positive';
  const vexExploitable = analysisState === 'exploitable';

  // Contradictory version entries or VEX claims fail safe to UNKNOWN.
  const contradictoryVersions = matchedAffected && matchedUnaffected;
  const contradictoryVex =
    (matchedAffected && (vexResolved || vexNotAffected)) || (matchedUnaffected && vexExploitable);

  let applicabilityStatus: ApplicabilityStatus;
  let matchConfidence: MatchConfidence;
  let evidenceSource: FindingEvidenceSource = analysisState ? 'CYCLONEDX_VEX' : 'CYCLONEDX_VULNERABILITIES';

  if (contradictoryVersions || contradictoryVex) {
    applicabilityStatus = 'UNKNOWN';
    matchConfidence = 'INSUFFICIENT_DATA';
  } else if (vexExploitable) {
    applicabilityStatus = 'AFFECTED';
    matchConfidence = matchedAffectedBy ?? 'BOM_REF_AFFECTS';
  } else if (vexResolved) {
    // VEX resolved applies strictly to this component instance (never relabels NOT_AFFECTED to FIXED or proves other versions).
    applicabilityStatus = hasIndeterminateEntry && versions.length > 0 && !matchedUnaffected ? 'UNKNOWN' : 'FIXED';
    matchConfidence = applicabilityStatus === 'FIXED' ? 'BOM_REF_AFFECTS' : 'INSUFFICIENT_DATA';
  } else if (vexNotAffected) {
    applicabilityStatus = 'NOT_AFFECTED';
    matchConfidence = matchedUnaffectedBy ?? 'BOM_REF_AFFECTS';
  } else if (matchedAffected) {
    applicabilityStatus = 'AFFECTED';
    matchConfidence = matchedAffectedBy ?? 'RANGE_EVALUATED';
  } else if (matchedUnaffected && !hasIndeterminateEntry) {
    applicabilityStatus = 'NOT_AFFECTED';
    matchConfidence = matchedUnaffectedBy ?? 'RANGE_EVALUATED';
  } else {
    applicabilityStatus = 'UNKNOWN';
    matchConfidence = 'INSUFFICIENT_DATA';
    evidenceSource = analysisState ? 'CYCLONEDX_VEX' : 'CYCLONEDX_VULNERABILITIES';
  }

  return {
    applicabilityStatus,
    matchConfidence,
    evidenceSource,
    fixedVersion,
    fixProvenance,
    recommendedUpgrade: cleanRecommendation,
  };
}
