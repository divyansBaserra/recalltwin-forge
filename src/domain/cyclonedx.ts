import { createHash } from 'node:crypto';
import { normalizePurlPackageIdentity } from './packageIdentity';
import {
  AdvisoryRating,
  AdvisoryReference,
  CycloneDxAffectVersion,
  CycloneDxAnalysisState,
  NormalizedPackageIdentityInput,
  VulnerabilitySeverity,
} from './types';
import { assertNonEmptyText, ValidationError } from './validation';

export const MAX_CYCLONEDX_COMPONENTS = 50;
export const MAX_CYCLONEDX_DEPENDENCIES = 100;
export const MAX_CYCLONEDX_EDGES = 150;
export const MAX_CYCLONEDX_VULNERABILITIES = 25;
export const MAX_AFFECTED_RANGE_RAW_BYTES = 2048;

const SUPPORTED_SPEC_VERSIONS = new Set<'1.4' | '1.5' | '1.6'>(['1.4', '1.5', '1.6']);

const VALID_COMPONENT_TYPES = new Set([
  'application',
  'framework',
  'library',
  'container',
  'operating-system',
  'device',
  'firmware',
  'file',
  'machine-learning-model',
  'data',
  'device-driver',
  'platform',
]);

const DIGEST_ALGS: Readonly<Record<string, { alg: string; len: number }>> = {
  'sha-256': { alg: 'sha256', len: 64 },
  sha256: { alg: 'sha256', len: 64 },
  'sha-384': { alg: 'sha384', len: 96 },
  sha384: { alg: 'sha384', len: 96 },
  'sha-512': { alg: 'sha512', len: 128 },
  sha512: { alg: 'sha512', len: 128 },
};

export interface ParsedCycloneDxServiceRoot {
  bomRef: string | null;
  name: string;
  version: string | null;
}

export interface ParsedCycloneDxPackageComponent {
  bomRef: string | null;
  role: 'ROOT' | 'COMPONENT';
  componentType: string;
  name: string;
  version: string | null;
  identity: NormalizedPackageIdentityInput;
}

export interface ParsedCycloneDxDependency {
  parentBomRef: string;
  dependencyBomRef: string;
}

export interface ParsedCycloneDxVulnerabilityAffect {
  targetBomRef: string;
  versions: CycloneDxAffectVersion[];
  affectedRangeRaw: string | null;
}

export interface ParsedCycloneDxVulnerability {
  primaryId: string;
  sourceName: string;
  sourceUrl: string | null;
  advisoryKeySha256: string;
  aliases: string[];
  references: AdvisoryReference[];
  ratings: AdvisoryRating[];
  primarySeverity: VulnerabilitySeverity;
  cvssVersion: string | null;
  cvssScore: number | null;
  cvssVector: string | null;
  cwes: number[];
  summary: string | null;
  description: string | null;
  recommendationText: string | null;
  publishedAt: string | null;
  updatedAt: string | null;
  analysisState: CycloneDxAnalysisState | null;
  analysisJustification: string | null;
  analysisDetail: string | null;
  affects: ParsedCycloneDxVulnerabilityAffect[];
}

export interface ParsedCycloneDxDocument {
  bomFormat: 'CycloneDX';
  specVersion: '1.4' | '1.5' | '1.6';
  serialNumber: string | null;
  bomVersion: number;
  declaredProjectKey?: string;
  serviceRoot: ParsedCycloneDxServiceRoot | null;
  components: ParsedCycloneDxPackageComponent[];
  dependencies: ParsedCycloneDxDependency[];
  vulnerabilities: ParsedCycloneDxVulnerability[];
}

function parseHashes(rawHashes: unknown): { digestAlg: string | null; digestHex: string | null } {
  if (rawHashes === undefined) {
    return { digestAlg: null, digestHex: null };
  }
  if (!Array.isArray(rawHashes) || rawHashes.length > 16) {
    throw new ValidationError('CycloneDX hashes must be an array of at most 16 items');
  }
  const seenAlgs = new Map<string, string>();
  for (const item of rawHashes) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) {
      throw new ValidationError('CycloneDX hash entry must be an object');
    }
    const obj = item as Record<string, unknown>;
    if (typeof obj.alg !== 'string' || typeof obj.content !== 'string') {
      throw new ValidationError('CycloneDX hash entry requires string alg and content');
    }
    const spec = DIGEST_ALGS[obj.alg.trim().toLowerCase()];
    if (!spec) {
      continue;
    }
    const hex = obj.content.trim().toLowerCase();
    if (hex.length !== spec.len || !/^[a-f0-9]+$/.test(hex)) {
      throw new ValidationError(`Invalid ${spec.alg} hash content in CycloneDX component`);
    }
    const prior = seenAlgs.get(spec.alg);
    if (prior && prior !== hex) {
      throw new ValidationError(`Conflicting duplicate ${spec.alg} hashes in CycloneDX component`);
    }
    seenAlgs.set(spec.alg, hex);
  }

  for (const preferred of ['sha256', 'sha512', 'sha384']) {
    const val = seenAlgs.get(preferred);
    if (val) {
      return { digestAlg: preferred, digestHex: val };
    }
  }
  return { digestAlg: null, digestHex: null };
}

function extractBomRef(entry: Record<string, unknown>, seenRefs: Set<string>): string | null {
  const raw = entry['bom-ref'];
  if (raw === undefined) {
    return null;
  }
  if (typeof raw !== 'string') {
    throw new ValidationError('CycloneDX bom-ref must be a string');
  }
  const cleaned = assertNonEmptyText(raw, 'bom-ref', 255);
  if (seenRefs.has(cleaned)) {
    throw new ValidationError(`Duplicate CycloneDX bom-ref detected: ${cleaned}`);
  }
  seenRefs.add(cleaned);
  return cleaned;
}

function assertComponentMetadataMatchesPurl(
  name: string,
  group: string | null,
  identity: NormalizedPackageIdentityInput,
): void {
  const fullSlash = identity.namespace ? `${identity.namespace}/${identity.packageName}` : null;
  const fullColon = identity.namespace ? `${identity.namespace}:${identity.packageName}` : null;
  let matches = false;

  if (identity.ecosystem === 'pypi') {
    const pepName = name.toLowerCase().replace(/[-_.]+/g, '-');
    matches = pepName === identity.packageName;
  } else if (identity.ecosystem === 'oci') {
    const lowerName = name.toLowerCase();
    matches = lowerName === identity.packageName || lowerName.endsWith(`/${identity.packageName}`);
  } else if (identity.ecosystem === 'nuget') {
    matches = name.toLowerCase() === identity.packageName.toLowerCase();
  } else {
    matches = name === identity.packageName || name === fullSlash || name === fullColon;
  }

  if (!matches) {
    throw new ValidationError(
      `CycloneDX component name '${name}' conflicts with PURL package identity '${identity.packageName}'`,
    );
  }
  if (group !== null && identity.namespace !== null) {
    const groupMatches =
      identity.ecosystem === 'golang'
        ? group === identity.namespace || group.toLowerCase() === identity.namespace.toLowerCase()
        : group === identity.namespace;
    if (!groupMatches) {
      throw new ValidationError(
        `CycloneDX component group '${group}' conflicts with PURL namespace '${identity.namespace}'`,
      );
    }
  }
}

function assertComponentVersionMatchesPurl(
  name: string,
  version: string | null,
  identity: NormalizedPackageIdentityInput,
): void {
  if (!version) {
    return;
  }
  if (identity.ecosystem === 'oci') {
    const trimmed = version.trim().toLowerCase();
    if (trimmed.startsWith('sha256:') && trimmed !== `sha256:${identity.digestHex}`) {
      throw new ValidationError(`CycloneDX OCI component version digest conflicts with PURL digest for ${name}`);
    }
    return;
  }
  if (identity.versionString === null) {
    throw new ValidationError(
      `CycloneDX component '${name}' specifies version '${version}' while checksum-pinned PURL omits version`,
    );
  }
  const matches =
    identity.ecosystem === 'pypi'
      ? version.toLowerCase() === identity.versionString.toLowerCase()
      : version === identity.versionString;
  if (!matches) {
    throw new ValidationError(`CycloneDX component version conflicts with PURL version for ${name}`);
  }
}

function parsePackageComponentEntry(
  rawEntry: unknown,
  role: 'ROOT' | 'COMPONENT',
  seenRefs: Set<string>,
): ParsedCycloneDxPackageComponent {
  if (!rawEntry || typeof rawEntry !== 'object' || Array.isArray(rawEntry)) {
    throw new ValidationError('CycloneDX component entry must be a JSON object');
  }
  const entry = rawEntry as Record<string, unknown>;
  if (entry.components !== undefined) {
    throw new ValidationError(
      'Nested CycloneDX components[].components[] are not supported; flatten inventory into top-level components[]',
    );
  }
  const componentType = typeof entry.type === 'string' ? entry.type.trim().toLowerCase() : '';
  if (!VALID_COMPONENT_TYPES.has(componentType)) {
    throw new ValidationError(`Unsupported CycloneDX component type: ${String(entry.type)}`);
  }
  const name = assertNonEmptyText(entry.name, 'component.name', 255);
  const group = entry.group !== undefined ? assertNonEmptyText(entry.group, 'component.group', 255) : null;
  const bomRef = extractBomRef(entry, seenRefs);
  const version =
    entry.version !== undefined ? assertNonEmptyText(entry.version, 'component.version', 128) : null;

  if (typeof entry.purl !== 'string' || entry.purl.trim().length === 0) {
    throw new ValidationError(`CycloneDX component ${name} requires a valid PURL`);
  }
  const identity = normalizePurlPackageIdentity(entry.purl);
  assertComponentMetadataMatchesPurl(name, group, identity);
  assertComponentVersionMatchesPurl(name, version, identity);

  const hashMeta = parseHashes(entry.hashes);
  if (hashMeta.digestHex && identity.digestHex) {
    if (identity.digestAlg === hashMeta.digestAlg && identity.digestHex !== hashMeta.digestHex) {
      throw new ValidationError(`Contradictory CycloneDX component hash and PURL digest for ${name}`);
    }
  } else if (hashMeta.digestHex && !identity.digestHex) {
    identity.digestAlg = hashMeta.digestAlg;
    identity.digestHex = hashMeta.digestHex;
  }

  return {
    bomRef,
    role,
    componentType,
    name,
    version,
    identity,
  };
}

function parseMetadataSection(
  rawMetadata: unknown,
  seenRefs: Set<string>,
): { serviceRoot: ParsedCycloneDxServiceRoot | null; packageRoot: ParsedCycloneDxPackageComponent | null } {
  if (rawMetadata === undefined) {
    return { serviceRoot: null, packageRoot: null };
  }
  if (!rawMetadata || typeof rawMetadata !== 'object' || Array.isArray(rawMetadata)) {
    throw new ValidationError('CycloneDX metadata must be a JSON object');
  }
  const meta = rawMetadata as Record<string, unknown>;
  if (meta.component === undefined) {
    return { serviceRoot: null, packageRoot: null };
  }
  if (!meta.component || typeof meta.component !== 'object' || Array.isArray(meta.component)) {
    throw new ValidationError('CycloneDX metadata.component must be a JSON object');
  }
  const comp = meta.component as Record<string, unknown>;
  if (comp.components !== undefined) {
    throw new ValidationError(
      'Nested CycloneDX metadata.component.components[] are not supported; declare components under top-level components[]',
    );
  }
  const componentType = typeof comp.type === 'string' ? comp.type.trim().toLowerCase() : '';
  if (!VALID_COMPONENT_TYPES.has(componentType)) {
    throw new ValidationError(`Unsupported CycloneDX metadata.component type: ${String(comp.type)}`);
  }
  if (typeof comp.purl === 'string' && comp.purl.trim().length > 0) {
    return { serviceRoot: null, packageRoot: parsePackageComponentEntry(comp, 'ROOT', seenRefs) };
  }
  if (componentType !== 'application' && componentType !== 'platform') {
    throw new ValidationError('CycloneDX metadata.component without PURL must have type application or platform');
  }
  const bomRef = extractBomRef(comp, seenRefs);
  const name = assertNonEmptyText(comp.name, 'metadata.component.name', 128);
  const version =
    comp.version !== undefined ? assertNonEmptyText(comp.version, 'metadata.component.version', 64) : null;
  return { serviceRoot: { bomRef, name, version }, packageRoot: null };
}

function parseDependenciesSection(
  rawDeps: unknown,
  declaredRefs: ReadonlySet<string>,
  serviceRootBomRef: string | null,
): ParsedCycloneDxDependency[] {
  if (rawDeps === undefined) {
    return [];
  }
  if (!Array.isArray(rawDeps)) {
    throw new ValidationError('CycloneDX dependencies must be an array');
  }
  if (rawDeps.length > MAX_CYCLONEDX_DEPENDENCIES) {
    throw new ValidationError(
      `CycloneDX dependencies exceed max limit of ${MAX_CYCLONEDX_DEPENDENCIES}`,
    );
  }
  const edges: ParsedCycloneDxDependency[] = [];
  const seenEdges = new Set<string>();
  for (const rawEntry of rawDeps) {
    if (!rawEntry || typeof rawEntry !== 'object' || Array.isArray(rawEntry)) {
      throw new ValidationError('Each CycloneDX dependency entry must be a JSON object');
    }
    const depObj = rawEntry as Record<string, unknown>;
    const parentRef = assertNonEmptyText(depObj.ref, 'dependencies[].ref', 255);
    if (!declaredRefs.has(parentRef)) {
      throw new ValidationError(`CycloneDX dependency ref references unknown component: ${parentRef}`);
    }
    if (depObj.dependsOn === undefined) {
      continue;
    }
    if (!Array.isArray(depObj.dependsOn)) {
      throw new ValidationError('CycloneDX dependencies[].dependsOn must be an array');
    }
    for (const targetRaw of depObj.dependsOn) {
      const targetRef = assertNonEmptyText(targetRaw, 'dependencies[].dependsOn[]', 255);
      if (!declaredRefs.has(targetRef)) {
        throw new ValidationError(
          `CycloneDX dependency target references unknown component: ${targetRef}`,
        );
      }
      if (serviceRootBomRef && targetRef === serviceRootBomRef) {
        throw new ValidationError(
          `CycloneDX root service '${targetRef}' cannot be referenced as a package dependency target`,
        );
      }
      if (parentRef === targetRef) {
        throw new ValidationError(`Self-referential dependency rejected for bom-ref: ${parentRef}`);
      }
      const key = `${parentRef}\u0000${targetRef}`;
      if (!seenEdges.has(key)) {
        seenEdges.add(key);
        edges.push({ parentBomRef: parentRef, dependencyBomRef: targetRef });
        if (edges.length > MAX_CYCLONEDX_EDGES) {
          throw new ValidationError(`CycloneDX dependency edges exceed max limit of ${MAX_CYCLONEDX_EDGES}`);
        }
      }
    }
  }
  return edges;
}

const VALID_VULN_SEVERITIES = new Set<VulnerabilitySeverity>([
  'CRITICAL',
  'HIGH',
  'MEDIUM',
  'LOW',
  'INFO',
  'NONE',
  'UNKNOWN',
]);

const SEVERITY_ORDER: Readonly<Record<VulnerabilitySeverity, number>> = {
  CRITICAL: 6,
  HIGH: 5,
  MEDIUM: 4,
  LOW: 3,
  INFO: 2,
  NONE: 1,
  UNKNOWN: 0,
};

const VALID_ANALYSIS_STATES = new Set<CycloneDxAnalysisState>([
  'resolved',
  'resolved_with_pedigree',
  'exploitable',
  'in_triage',
  'false_positive',
  'not_affected',
]);

const VALID_AFFECT_STATUSES = new Set(['affected', 'unaffected', 'unknown']);

function parseOptionalHttpsUrl(raw: unknown, fieldName: string): string | null {
  if (raw === undefined) {
    return null;
  }
  const text = assertNonEmptyText(raw, fieldName, 512);
  let parsedUrl: URL;
  try {
    parsedUrl = new URL(text);
  } catch {
    throw new ValidationError(`Invalid URL in ${fieldName}`);
  }
  if (parsedUrl.protocol !== 'https:' || parsedUrl.username || parsedUrl.password) {
    throw new ValidationError(`${fieldName} must be an HTTPS URL without credentials`);
  }
  return parsedUrl.toString().slice(0, 512);
}

function deriveCvssVersionLabel(method: string | null): string | null {
  if (!method) return null;
  const upper = method.toUpperCase();
  if (upper === 'CVSSV4') return '4.0';
  if (upper === 'CVSSV31') return '3.1';
  if (upper === 'CVSSV3') return '3.0';
  if (upper === 'CVSSV2') return '2.0';
  return null;
}

function parseVulnerabilityRatings(rawRatings: unknown): {
  ratings: AdvisoryRating[];
  primarySeverity: VulnerabilitySeverity;
  cvssVersion: string | null;
  cvssScore: number | null;
  cvssVector: string | null;
} {
  if (rawRatings === undefined) {
    return { ratings: [], primarySeverity: 'UNKNOWN', cvssVersion: null, cvssScore: null, cvssVector: null };
  }
  if (!Array.isArray(rawRatings) || rawRatings.length > 8) {
    throw new ValidationError('CycloneDX vulnerability ratings must be an array of at most 8 items');
  }
  const ratings: AdvisoryRating[] = [];
  for (const item of rawRatings) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) {
      throw new ValidationError('CycloneDX rating entry must be a JSON object');
    }
    const obj = item as Record<string, unknown>;
    let severity: VulnerabilitySeverity = 'UNKNOWN';
    if (obj.severity !== undefined) {
      if (typeof obj.severity !== 'string') {
        throw new ValidationError('CycloneDX rating.severity must be a string');
      }
      const norm = obj.severity.trim().toUpperCase();
      if (!VALID_VULN_SEVERITIES.has(norm as VulnerabilitySeverity)) {
        throw new ValidationError(`Unsupported CycloneDX vulnerability severity: ${obj.severity}`);
      }
      severity = norm as VulnerabilitySeverity;
    }
    let score: number | null = null;
    if (obj.score !== undefined) {
      if (typeof obj.score !== 'number' || !Number.isFinite(obj.score) || obj.score < 0 || obj.score > 10) {
        throw new ValidationError('CycloneDX rating.score must be a finite number between 0 and 10');
      }
      score = Math.round(obj.score * 10) / 10;
    }
    const method = obj.method !== undefined ? assertNonEmptyText(obj.method, 'rating.method', 32) : null;
    const vector = obj.vector !== undefined ? assertNonEmptyText(obj.vector, 'rating.vector', 128) : null;
    const srcObj =
      obj.source && typeof obj.source === 'object' && !Array.isArray(obj.source)
        ? (obj.source as Record<string, unknown>)
        : null;
    const sourceName = srcObj?.name !== undefined ? assertNonEmptyText(srcObj.name, 'rating.source.name', 64) : null;

    ratings.push({ severity, score, method, vector, sourceName });
  }

  let chosen: AdvisoryRating | undefined;
  for (const r of ratings) {
    if (!chosen) {
      chosen = r;
      continue;
    }
    const rHasScore = r.score !== null;
    const cHasScore = chosen.score !== null;
    if (rHasScore !== cHasScore) {
      if (rHasScore) chosen = r;
      continue;
    }
    if (rHasScore && cHasScore && r.score !== chosen.score) {
      if ((r.score as number) > (chosen.score as number)) chosen = r;
      continue;
    }
    if (SEVERITY_ORDER[r.severity] > SEVERITY_ORDER[chosen.severity]) {
      chosen = r;
    }
  }

  return {
    ratings,
    primarySeverity: chosen?.severity ?? 'UNKNOWN',
    cvssVersion: deriveCvssVersionLabel(chosen?.method ?? null),
    cvssScore: chosen?.score ?? null,
    cvssVector: chosen?.vector ?? null,
  };
}

function parseVulnerabilitiesSection(
  rawVulns: unknown,
  packageRefs: ReadonlySet<string>,
  declaredRefs: ReadonlySet<string>,
): ParsedCycloneDxVulnerability[] {
  if (rawVulns === undefined) {
    return [];
  }
  if (!Array.isArray(rawVulns)) {
    throw new ValidationError('CycloneDX vulnerabilities must be an array');
  }
  if (rawVulns.length > MAX_CYCLONEDX_VULNERABILITIES) {
    throw new ValidationError(
      `CycloneDX vulnerabilities exceed max limit of ${MAX_CYCLONEDX_VULNERABILITIES}`,
    );
  }

  const parsedList: ParsedCycloneDxVulnerability[] = [];
  for (const rawEntry of rawVulns) {
    if (!rawEntry || typeof rawEntry !== 'object' || Array.isArray(rawEntry)) {
      throw new ValidationError('Each CycloneDX vulnerability entry must be a JSON object');
    }
    const obj = rawEntry as Record<string, unknown>;
    const primaryId = assertNonEmptyText(obj.id, 'vulnerabilities[].id', 128);

    let sourceName = 'UNSPECIFIED';
    let sourceUrl: string | null = null;
    if (obj.source !== undefined) {
      if (!obj.source || typeof obj.source !== 'object' || Array.isArray(obj.source)) {
        throw new ValidationError(`CycloneDX vulnerability ${primaryId} source must be an object`);
      }
      const srcObj = obj.source as Record<string, unknown>;
      if (srcObj.name !== undefined) {
        sourceName = assertNonEmptyText(srcObj.name, 'vulnerabilities[].source.name', 64);
      }
      sourceUrl = parseOptionalHttpsUrl(srcObj.url, 'vulnerabilities[].source.url');
    }

    const canonicalIdentityTuple = JSON.stringify([
      'adv:v1',
      sourceName.trim().toLowerCase(),
      primaryId.trim(),
    ]);
    const advisoryKeySha256 = createHash('sha256').update(canonicalIdentityTuple, 'utf8').digest('hex');

    const references: AdvisoryReference[] = [];
    const aliases: string[] = [];
    if (obj.references !== undefined) {
      if (!Array.isArray(obj.references) || obj.references.length > 16) {
        throw new ValidationError(`CycloneDX vulnerability ${primaryId} references exceed max 16`);
      }
      for (const refItem of obj.references) {
        if (!refItem || typeof refItem !== 'object' || Array.isArray(refItem)) {
          throw new ValidationError(`Invalid reference entry in vulnerability ${primaryId}`);
        }
        const refObj = refItem as Record<string, unknown>;
        const refId = refObj.id !== undefined ? assertNonEmptyText(refObj.id, 'references[].id', 128) : null;
        const refSrc =
          refObj.source && typeof refObj.source === 'object' && !Array.isArray(refObj.source)
            ? (refObj.source as Record<string, unknown>)
            : null;
        const refSourceName =
          refSrc?.name !== undefined ? assertNonEmptyText(refSrc.name, 'references[].source.name', 64) : null;
        const refSourceUrl = refSrc
          ? parseOptionalHttpsUrl(refSrc.url, 'references[].source.url')
          : null;
        if (refId && refId !== primaryId && !aliases.includes(refId) && aliases.length < 16) {
          aliases.push(refId);
        }
        references.push({ id: refId, url: refSourceUrl, sourceName: refSourceName });
      }
    }
    if (obj.advisories !== undefined) {
      if (!Array.isArray(obj.advisories) || obj.advisories.length > 16) {
        throw new ValidationError(`CycloneDX vulnerability ${primaryId} advisories exceed max 16`);
      }
      for (const advItem of obj.advisories) {
        if (!advItem || typeof advItem !== 'object' || Array.isArray(advItem)) {
          throw new ValidationError(`Invalid advisories entry in vulnerability ${primaryId}`);
        }
        const advObj = advItem as Record<string, unknown>;
        const advUrl = parseOptionalHttpsUrl(advObj.url, 'advisories[].url');
        const advTitle =
          advObj.title !== undefined ? assertNonEmptyText(advObj.title, 'advisories[].title', 128) : null;
        if (references.length < 16 && (advUrl || advTitle)) {
          references.push({ id: null, url: advUrl, sourceName: advTitle });
        }
      }
    }

    const cwes: number[] = [];
    if (obj.cwes !== undefined) {
      if (!Array.isArray(obj.cwes) || obj.cwes.length > 16) {
        throw new ValidationError(`CycloneDX vulnerability ${primaryId} cwes exceed max 16`);
      }
      for (const rawCwe of obj.cwes) {
        if (typeof rawCwe !== 'number' || !Number.isInteger(rawCwe) || rawCwe <= 0 || rawCwe > 99_999) {
          throw new ValidationError(`Invalid CWE number in vulnerability ${primaryId}`);
        }
        if (!cwes.includes(rawCwe)) {
          cwes.push(rawCwe);
        }
      }
    }

    const ratingSummary = parseVulnerabilityRatings(obj.ratings);
    const description =
      obj.description !== undefined
        ? assertNonEmptyText(obj.description, 'vulnerabilities[].description', 4000)
        : obj.detail !== undefined
          ? assertNonEmptyText(obj.detail, 'vulnerabilities[].detail', 4000)
          : null;
    const summary = description ? description.slice(0, 255) : null;
    const recommendationText =
      obj.recommendation !== undefined
        ? assertNonEmptyText(obj.recommendation, 'vulnerabilities[].recommendation', 512)
        : null;
    const publishedAt =
      obj.published !== undefined ? assertNonEmptyText(obj.published, 'vulnerabilities[].published', 40) : null;
    const updatedAt =
      obj.updated !== undefined ? assertNonEmptyText(obj.updated, 'vulnerabilities[].updated', 40) : null;

    let analysisState: CycloneDxAnalysisState | null = null;
    let analysisJustification: string | null = null;
    let analysisDetail: string | null = null;
    if (obj.analysis !== undefined) {
      if (!obj.analysis || typeof obj.analysis !== 'object' || Array.isArray(obj.analysis)) {
        throw new ValidationError(`CycloneDX vulnerability ${primaryId} analysis must be an object`);
      }
      const anObj = obj.analysis as Record<string, unknown>;
      if (anObj.state !== undefined) {
        if (typeof anObj.state !== 'string') {
          throw new ValidationError(`CycloneDX analysis.state must be a string for ${primaryId}`);
        }
        const normState = anObj.state.trim().toLowerCase();
        if (!VALID_ANALYSIS_STATES.has(normState as CycloneDxAnalysisState)) {
          throw new ValidationError(`Unsupported CycloneDX analysis.state: ${anObj.state}`);
        }
        analysisState = normState as CycloneDxAnalysisState;
      }
      if (anObj.justification !== undefined) {
        analysisJustification = assertNonEmptyText(anObj.justification, 'analysis.justification', 64);
      }
      if (anObj.detail !== undefined) {
        analysisDetail = assertNonEmptyText(anObj.detail, 'analysis.detail', 512);
      }
    }

    const affects: ParsedCycloneDxVulnerabilityAffect[] = [];
    if (obj.affects !== undefined) {
      if (!Array.isArray(obj.affects) || obj.affects.length > 25) {
        throw new ValidationError(`CycloneDX vulnerability ${primaryId} affects[] exceeds max 25`);
      }
      const seenTargets = new Set<string>();
      for (const affRaw of obj.affects) {
        if (!affRaw || typeof affRaw !== 'object' || Array.isArray(affRaw)) {
          throw new ValidationError(`Invalid affects[] entry in vulnerability ${primaryId}`);
        }
        const affObj = affRaw as Record<string, unknown>;
        const targetBomRef = assertNonEmptyText(affObj.ref, 'vulnerabilities[].affects[].ref', 255);
        if (!declaredRefs.has(targetBomRef)) {
          throw new ValidationError(
            `CycloneDX vulnerability ${primaryId} affects unknown bom-ref '${targetBomRef}'`,
          );
        }
        if (!packageRefs.has(targetBomRef)) {
          throw new ValidationError(
            `CycloneDX vulnerability ${primaryId} targets non-package root '${targetBomRef}', which cannot receive package findings`,
          );
        }
        if (seenTargets.has(targetBomRef)) {
          throw new ValidationError(
            `Duplicate affects[].ref '${targetBomRef}' in CycloneDX vulnerability ${primaryId}`,
          );
        }
        seenTargets.add(targetBomRef);

        const versions: CycloneDxAffectVersion[] = [];
        if (affObj.versions !== undefined) {
          if (!Array.isArray(affObj.versions) || affObj.versions.length > 25) {
            throw new ValidationError(
              `CycloneDX vulnerability ${primaryId} affects[${targetBomRef}].versions exceeds max 25`,
            );
          }
          for (const verRaw of affObj.versions) {
            if (!verRaw || typeof verRaw !== 'object' || Array.isArray(verRaw)) {
              throw new ValidationError(`Invalid affects[].versions[] item in ${primaryId}`);
            }
            const verObj = verRaw as Record<string, unknown>;
            const version =
              verObj.version !== undefined ? assertNonEmptyText(verObj.version, 'versions[].version', 128) : null;
            const range =
              verObj.range !== undefined ? assertNonEmptyText(verObj.range, 'versions[].range', 256) : null;
            if (!version && !range) {
              throw new ValidationError(
                `CycloneDX affects[].versions[] entry in ${primaryId} requires version or range`,
              );
            }
            let status: 'affected' | 'unaffected' | 'unknown' | null = null;
            if (verObj.status !== undefined) {
              if (typeof verObj.status !== 'string') {
                throw new ValidationError(`CycloneDX versions[].status must be a string in ${primaryId}`);
              }
              const s = verObj.status.trim().toLowerCase();
              if (!VALID_AFFECT_STATUSES.has(s)) {
                throw new ValidationError(`Unsupported CycloneDX version status '${verObj.status}' in ${primaryId}`);
              }
              status = s as 'affected' | 'unaffected' | 'unknown';
            }
            versions.push({ version, range, status });
          }
        }
        const affectedRangeRaw = versions.length > 0 ? JSON.stringify(versions) : null;
        if (affectedRangeRaw && Buffer.byteLength(affectedRangeRaw, 'utf8') > MAX_AFFECTED_RANGE_RAW_BYTES) {
          throw new ValidationError(
            `CycloneDX affects[${targetBomRef}].versions exceeds ${MAX_AFFECTED_RANGE_RAW_BYTES} bytes in ${primaryId}`,
          );
        }
        affects.push({ targetBomRef, versions, affectedRangeRaw });
      }
    }

    parsedList.push({
      primaryId,
      sourceName,
      sourceUrl,
      advisoryKeySha256,
      aliases,
      references,
      ...ratingSummary,
      cwes,
      summary,
      description,
      recommendationText,
      publishedAt,
      updatedAt,
      analysisState,
      analysisJustification,
      analysisDetail,
      affects,
    });
  }

  return parsedList;
}

/**
 * Validates and parses offline CycloneDX 1.4-1.6 JSON documents strictly without
 * any external network calls or implicit PURL fabrication.
 */
export function parseCycloneDxDocument(raw: unknown): ParsedCycloneDxDocument {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new ValidationError('CycloneDX SBOM payload must be a JSON object');
  }
  const obj = raw as Record<string, unknown>;
  if (obj.spdxVersion !== undefined || obj.SPDXID !== undefined) {
    throw new ValidationError('SPDX format is not supported; provide CycloneDX JSON 1.4-1.6');
  }
  if (obj.bomFormat !== 'CycloneDX') {
    throw new ValidationError('Unsupported SBOM format: bomFormat must be CycloneDX');
  }
  if (typeof obj.specVersion !== 'string' || !SUPPORTED_SPEC_VERSIONS.has(obj.specVersion as '1.4' | '1.5' | '1.6')) {
    throw new ValidationError(`Unsupported CycloneDX specVersion: ${String(obj.specVersion)}`);
  }
  const specVersion = obj.specVersion as '1.4' | '1.5' | '1.6';

  if (obj.services !== undefined && (!Array.isArray(obj.services) || obj.services.length > 0)) {
    throw new ValidationError('CycloneDX services[] inventory is not supported');
  }

  const serialNumber =
    obj.serialNumber !== undefined ? assertNonEmptyText(obj.serialNumber, 'serialNumber', 150) : null;

  let bomVersion = 1;
  if (obj.version !== undefined) {
    if (typeof obj.version !== 'number' || !Number.isInteger(obj.version) || obj.version < 1 || obj.version > 1_000_000) {
      throw new ValidationError('CycloneDX version must be a positive integer');
    }
    bomVersion = obj.version;
  }

  let declaredProjectKey: string | undefined;
  if (obj.projectKey !== undefined) {
    if (typeof obj.projectKey !== 'string' || obj.projectKey.trim().length === 0) {
      throw new ValidationError('Invalid projectKey in SBOM payload');
    }
    declaredProjectKey = obj.projectKey.trim().toUpperCase();
  }

  if (obj.components !== undefined && !Array.isArray(obj.components)) {
    throw new ValidationError('CycloneDX components must be an array');
  }
  const rawComponents = (obj.components as unknown[] | undefined) ?? [];
  const seenRefs = new Set<string>();
  const { serviceRoot, packageRoot } = parseMetadataSection(obj.metadata, seenRefs);
  const totalCount = rawComponents.length + (packageRoot ? 1 : 0);
  if (totalCount > MAX_CYCLONEDX_COMPONENTS) {
    throw new ValidationError(`CycloneDX components exceed max limit of ${MAX_CYCLONEDX_COMPONENTS}`);
  }

  const components: ParsedCycloneDxPackageComponent[] = [];
  if (packageRoot) {
    components.push(packageRoot);
  }
  for (const entry of rawComponents) {
    components.push(parsePackageComponentEntry(entry, 'COMPONENT', seenRefs));
  }

  if (components.length === 0 && !serviceRoot) {
    throw new ValidationError('CycloneDX SBOM must contain at least one component or metadata.component');
  }

  const dependencies = parseDependenciesSection(obj.dependencies, seenRefs, serviceRoot?.bomRef ?? null);
  const packageRefs = new Set(
    components.map((c) => c.bomRef).filter((ref): ref is string => typeof ref === 'string' && ref.length > 0),
  );
  const vulnerabilities = parseVulnerabilitiesSection(obj.vulnerabilities, packageRefs, seenRefs);

  return {
    bomFormat: 'CycloneDX',
    specVersion,
    serialNumber,
    bomVersion,
    declaredProjectKey,
    serviceRoot,
    components,
    dependencies,
    vulnerabilities,
  };
}
