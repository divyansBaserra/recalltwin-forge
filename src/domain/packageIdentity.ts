import { createHash } from 'node:crypto';
import {
  ComponentLot,
  NormalizedPackageIdentityInput,
  RegistryTrustLevel,
  SupportedPurlEcosystem,
} from './types';
import { ValidationError } from './validation';

/**
 * Pinned commit of package-url/purl-spec types/*-definition.json (schema 1.1)
 * inspected directly prior to implementation.
 */
export const PINNED_PURL_SPEC_COMMIT = 'df21d206934757db4615b4887f83754cc3287459';

interface PinnedPurlTypeSpec {
  readonly type: SupportedPurlEcosystem;
  readonly useRepository: boolean;
  readonly defaultRepositoryUrl: string | null;
  readonly publicOrigins: readonly string[];
  readonly namespaceRequirement: 'required' | 'optional' | 'prohibited';
  readonly namespaceCaseSensitive: boolean;
  readonly nameCaseSensitive: boolean;
  readonly versionCaseSensitive: boolean;
  readonly allowSubpath: boolean;
  readonly typeQualifiers: readonly string[];
}

const UNIVERSAL_QUALIFIERS = new Set([
  'repository_url',
  'download_url',
  'vcs_url',
  'file_name',
  'checksum',
]);

export const PINNED_PURL_TYPE_SPECS: Readonly<Record<SupportedPurlEcosystem, PinnedPurlTypeSpec>> = {
  npm: {
    type: 'npm',
    useRepository: true,
    defaultRepositoryUrl: 'https://registry.npmjs.org',
    publicOrigins: ['https://registry.npmjs.org'],
    namespaceRequirement: 'optional',
    namespaceCaseSensitive: true,
    nameCaseSensitive: true,
    versionCaseSensitive: true,
    allowSubpath: true,
    typeQualifiers: [],
  },
  pypi: {
    type: 'pypi',
    useRepository: true,
    defaultRepositoryUrl: 'https://pypi.org',
    publicOrigins: ['https://pypi.org', 'https://files.pythonhosted.org'],
    namespaceRequirement: 'prohibited',
    namespaceCaseSensitive: false,
    nameCaseSensitive: false,
    versionCaseSensitive: false,
    allowSubpath: true,
    typeQualifiers: ['file_name'],
  },
  maven: {
    type: 'maven',
    useRepository: true,
    defaultRepositoryUrl: 'https://repo.maven.apache.org/maven2',
    publicOrigins: ['https://repo.maven.apache.org/maven2', 'https://repo1.maven.org/maven2'],
    namespaceRequirement: 'required',
    namespaceCaseSensitive: true,
    nameCaseSensitive: true,
    versionCaseSensitive: true,
    allowSubpath: true,
    typeQualifiers: ['classifier', 'type'],
  },
  golang: {
    type: 'golang',
    useRepository: true,
    defaultRepositoryUrl: null,
    publicOrigins: ['https://proxy.golang.org'],
    namespaceRequirement: 'required',
    namespaceCaseSensitive: true,
    nameCaseSensitive: true,
    versionCaseSensitive: true,
    allowSubpath: true,
    typeQualifiers: [],
  },
  nuget: {
    type: 'nuget',
    useRepository: true,
    defaultRepositoryUrl: 'https://www.nuget.org',
    publicOrigins: ['https://www.nuget.org', 'https://api.nuget.org'],
    namespaceRequirement: 'prohibited',
    namespaceCaseSensitive: false,
    nameCaseSensitive: true,
    versionCaseSensitive: true,
    allowSubpath: true,
    typeQualifiers: [],
  },
  cargo: {
    type: 'cargo',
    useRepository: true,
    defaultRepositoryUrl: 'https://crates.io',
    publicOrigins: ['https://crates.io'],
    namespaceRequirement: 'prohibited',
    namespaceCaseSensitive: false,
    nameCaseSensitive: true,
    versionCaseSensitive: true,
    allowSubpath: true,
    typeQualifiers: [],
  },
  oci: {
    type: 'oci',
    useRepository: true,
    defaultRepositoryUrl: null,
    publicOrigins: [],
    namespaceRequirement: 'prohibited',
    namespaceCaseSensitive: false,
    nameCaseSensitive: false,
    versionCaseSensitive: false,
    allowSubpath: true,
    typeQualifiers: ['arch', 'repository_url', 'tag'],
  },
};

export const PKG_IDENTITY_BOUNDS = {
  namespace: 255,
  packageName: 255,
  versionString: 128,
  ecosystem: 32,
  registryOrigin: 512,
  digestAlg: 24,
  digestHex: 128,
  registryAlias: 512,
  canonicalPurl: 2048,
  rawPurl: 2048,
  canonicalArtifactIdentity: 4096,
  qualifiersJson: 4096,
} as const;

const PURL_TYPE_PATTERN = /^[a-z][a-z0-9.+-]{0,31}$/;
const QUALIFIER_KEY_PATTERN = /^[a-zA-Z_.-][a-zA-Z0-9_.-]{0,63}$/;
const APPROVED_DIGEST_LENGTHS: Readonly<Record<string, number>> = {
  sha256: 64,
  sha384: 96,
  sha512: 128,
};
const DNS_LABEL_PATTERN = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;
const IPV4_PATTERN = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
const OCI_PLATFORM_QUALIFIERS = ['arch', 'os', 'variant'] as const;

function computeSha256Hex(input: string): string {
  return createHash('sha256').update(input, 'utf8').digest('hex');
}

function strictDecodeComponent(raw: string, fieldName: string): string {
  try {
    return decodeURIComponent(raw);
  } catch {
    throw new ValidationError(`Malformed percent-encoding in PURL ${fieldName}`);
  }
}

function encodeRfc3986Segment(value: string): string {
  return encodeURIComponent(value).replace(/[!'()*]/g, (c) =>
    `%${c.charCodeAt(0).toString(16).toUpperCase()}`,
  );
}

function parseApprovedDigest(raw: string, fieldName: string): { alg: string; hex: string } {
  const m = /^([a-z0-9_+.-]{2,24}):([a-f0-9]+)$/i.exec(raw.trim());
  if (!m) {
    throw new ValidationError(`Malformed digest in ${fieldName}`);
  }
  const alg = m[1].toLowerCase();
  const hex = m[2].toLowerCase();
  const expectedLen = APPROVED_DIGEST_LENGTHS[alg];
  if (!expectedLen) {
    throw new ValidationError(`Unsupported digest algorithm in ${fieldName}: ${alg}`);
  }
  if (hex.length !== expectedLen) {
    throw new ValidationError(
      `Invalid ${alg} digest length in ${fieldName}: expected ${expectedLen} hex chars, got ${hex.length}`,
    );
  }
  return { alg, hex };
}

function validateHostname(hostname: string, allowBracketedIpv6: boolean = false): void {
  if (!hostname || hostname.length > 253) {
    throw new ValidationError('repository_url hostname is empty or too long');
  }
  if (hostname.startsWith('[') && hostname.endsWith(']')) {
    if (!allowBracketedIpv6) {
      throw new ValidationError('repository_url contains invalid bracketed host');
    }
    return;
  }
  const ipv4 = IPV4_PATTERN.exec(hostname);
  if (ipv4) {
    for (let i = 1; i <= 4; i += 1) {
      const octet = Number(ipv4[i]);
      if (!Number.isInteger(octet) || octet < 0 || octet > 255) {
        throw new ValidationError('repository_url contains invalid IPv4 octet');
      }
    }
    return;
  }
  if (/^\d+(?:\.\d+)*$/.test(hostname)) {
    throw new ValidationError('repository_url contains malformed numeric hostname');
  }
  const labels = hostname.split('.');
  for (const label of labels) {
    if (!DNS_LABEL_PATTERN.test(label)) {
      throw new ValidationError('repository_url contains malformed DNS hostname');
    }
  }
}

function validatePortString(portText: string): number {
  if (!/^[1-9]\d{0,4}$/.test(portText)) {
    throw new ValidationError('repository_url port must be a valid integer between 1 and 65535');
  }
  const portNum = Number(portText);
  if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
    throw new ValidationError('repository_url port out of valid range 1..65535');
  }
  return portNum;
}

function validateCleanPathSegments(rawPath: string): string {
  if (!rawPath || rawPath === '/') {
    return '';
  }
  if (rawPath.includes('//')) {
    throw new ValidationError('repository_url path must not contain empty // segments');
  }
  const trimmed = rawPath.replace(/\/+$/, '');
  if (!trimmed) {
    return '';
  }
  const segments = trimmed.split('/').slice(1);
  for (const seg of segments) {
    if (seg === '.' || seg === '..' || seg.length === 0) {
      throw new ValidationError('repository_url path must not contain dot segments');
    }
  }
  return trimmed;
}

/**
 * Normalizes untrusted repository_url inputs deterministically with zero network I/O.
 */
export function normalizeRepositoryUrl(rawUrl: string): {
  normalizedUrl: string;
  hostname: string;
} {
  const trimmed = rawUrl.trim();
  if (!trimmed || trimmed.length > PKG_IDENTITY_BOUNDS.registryOrigin || /[\s\u0000-\u001f]/.test(trimmed)) {
    throw new ValidationError('repository_url contains invalid characters or length');
  }
  if (trimmed.includes('?') || trimmed.includes('#') || trimmed.includes('@')) {
    throw new ValidationError('repository_url must not contain credentials, query, or fragment');
  }
  // Treat scheme prefixes (other than host:port/...) strictly so ftp:, file:, javascript: fail closed.
  if (/^[a-z][a-z0-9+.-]*:(?:\/\/|[^0-9])/i.test(trimmed) || /^[a-z][a-z0-9+.-]*:$/i.test(trimmed)) {
    if (!/^https?:\/\//i.test(trimmed)) {
      throw new ValidationError('repository_url must use http or https scheme');
    }
    const afterScheme = trimmed.replace(/^https?:\/\//i, '');
    const slashIdx = afterScheme.indexOf('/');
    const rawPathPart = slashIdx === -1 ? '' : afterScheme.slice(slashIdx);
    validateCleanPathSegments(rawPathPart);

    let parsed: URL;
    try {
      parsed = new URL(trimmed);
    } catch {
      throw new ValidationError('repository_url is not a valid URL');
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      throw new ValidationError('repository_url must use http or https scheme');
    }
    if (parsed.username || parsed.password || parsed.search || parsed.hash) {
      throw new ValidationError('repository_url must not contain credentials, query, or fragment');
    }
    const hostname = parsed.hostname.toLowerCase();
    validateHostname(hostname, true);
    if (parsed.port) {
      validatePortString(parsed.port);
    }
    const isDefaultPort =
      (parsed.protocol === 'https:' && parsed.port === '443') ||
      (parsed.protocol === 'http:' && parsed.port === '80');
    const portSuffix = parsed.port && !isDefaultPort ? `:${parsed.port}` : '';
    const cleanPath = validateCleanPathSegments(parsed.pathname);
    return {
      normalizedUrl: `${parsed.protocol}//${hostname}${portSuffix}${cleanPath}`,
      hostname,
    };
  }

  const slashIdx = trimmed.indexOf('/');
  const hostPort = slashIdx === -1 ? trimmed : trimmed.slice(0, slashIdx);
  const rawPath = slashIdx === -1 ? '' : trimmed.slice(slashIdx);
  const colonIdx = hostPort.lastIndexOf(':');
  const hostOnly = (colonIdx === -1 ? hostPort : hostPort.slice(0, colonIdx)).toLowerCase();
  const portText = colonIdx === -1 ? null : hostPort.slice(colonIdx + 1);
  validateHostname(hostOnly, false);
  const portNum = portText !== null ? validatePortString(portText) : null;
  const cleanPath = validateCleanPathSegments(rawPath);
  return {
    normalizedUrl: `${hostOnly}${portNum !== null ? `:${portNum}` : ''}${cleanPath}`,
    hostname: hostOnly,
  };
}

export function isApprovedPublicRegistryOrigin(ecosystem: string, normalizedOrigin: string): boolean {
  if (!normalizedOrigin.startsWith('https://')) {
    return false;
  }
  const spec = isSupportedEcosystem(ecosystem) ? PINNED_PURL_TYPE_SPECS[ecosystem] : undefined;
  return spec ? spec.publicOrigins.includes(normalizedOrigin) : false;
}

function classifyRegistryOrigin(
  type: string,
  qualifiers: ReadonlyMap<string, string>,
): { registryOrigin: string; registryTrust: RegistryTrustLevel; updatedQualifiers: Map<string, string> } {
  const updated = new Map(qualifiers);
  const rawRepoUrl = updated.get('repository_url');
  if (!rawRepoUrl) {
    return {
      registryOrigin: 'UNSPECIFIED',
      registryTrust: 'UNKNOWN',
      updatedQualifiers: updated,
    };
  }
  const { normalizedUrl } = normalizeRepositoryUrl(rawRepoUrl);
  const canonicalOrigin = type === 'oci' ? normalizedUrl.toLowerCase() : normalizedUrl;
  updated.set('repository_url', canonicalOrigin);
  const isPublic = isApprovedPublicRegistryOrigin(type, canonicalOrigin);
  return {
    registryOrigin: canonicalOrigin,
    registryTrust: isPublic ? 'CLAIMED_PUBLIC' : 'CLAIMED_PRIVATE',
    updatedQualifiers: updated,
  };
}

function isSupportedEcosystem(value: string): value is SupportedPurlEcosystem {
  return Object.prototype.hasOwnProperty.call(PINNED_PURL_TYPE_SPECS, value);
}

function parseQualifiers(rawQuery: string | null): Map<string, string> {
  const result = new Map<string, string>();
  if (rawQuery === null || rawQuery.length === 0) {
    return result;
  }
  const pairs = rawQuery.split('&');
  for (const pair of pairs) {
    if (pair.length === 0) {
      throw new ValidationError('Empty qualifier pair in PURL query');
    }
    const eqIdx = pair.indexOf('=');
    if (eqIdx <= 0) {
      throw new ValidationError('Malformed qualifier without key=value syntax');
    }
    const rawKey = pair.slice(0, eqIdx);
    const rawVal = pair.slice(eqIdx + 1);
    if (!QUALIFIER_KEY_PATTERN.test(rawKey)) {
      throw new ValidationError(`Invalid PURL qualifier key: ${rawKey}`);
    }
    const key = rawKey.toLowerCase();
    if (result.has(key)) {
      throw new ValidationError(`Duplicate PURL qualifier key: ${key}`);
    }
    const decoded = strictDecodeComponent(rawVal, `qualifier ${key}`);
    if (decoded.length === 0) {
      continue;
    }
    result.set(key, decoded);
  }
  return result;
}

function normalizeQualifierValues(qualifiers: ReadonlyMap<string, string>): Map<string, string> {
  const out = new Map<string, string>();
  const sortedKeys = Array.from(qualifiers.keys()).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  for (const key of sortedKeys) {
    const val = qualifiers.get(key)!;
    if (key === 'checksum') {
      const parsed = parseApprovedDigest(val, 'PURL checksum qualifier');
      out.set(key, `${parsed.alg}:${parsed.hex}`);
    } else {
      out.set(key, val);
    }
  }
  return out;
}

function extractDigest(
  ecosystem: string,
  version: string | null,
  qualifiers: ReadonlyMap<string, string>,
): { digestAlg: string | null; digestHex: string | null } {
  const checksumRaw = qualifiers.get('checksum');
  const checksumDigest = checksumRaw ? parseApprovedDigest(checksumRaw, 'checksum qualifier') : null;

  if (ecosystem === 'oci') {
    const versionDigest = version ? parseApprovedDigest(version, 'OCI PURL version') : null;
    if (versionDigest && checksumDigest) {
      if (versionDigest.alg !== checksumDigest.alg || versionDigest.hex !== checksumDigest.hex) {
        throw new ValidationError('Contradictory OCI version digest and checksum qualifier');
      }
    }
    const chosen = versionDigest ?? checksumDigest;
    if (!chosen || chosen.alg !== 'sha256') {
      throw new ValidationError(
        'OCI release identity requires a valid 64-hex sha256 digest; mutable tags alone are insufficient',
      );
    }
    return { digestAlg: chosen.alg, digestHex: chosen.hex };
  }

  if (checksumDigest) {
    return { digestAlg: checksumDigest.alg, digestHex: checksumDigest.hex };
  }
  return { digestAlg: null, digestHex: null };
}

function normalizeSubpath(rawSubpath: string | null): string | null {
  if (!rawSubpath) {
    return null;
  }
  const rawSegments = rawSubpath.split('/').filter((s) => s.length > 0);
  if (rawSegments.length === 0) {
    return null;
  }
  const decodedSegments: string[] = [];
  for (const seg of rawSegments) {
    const decoded = strictDecodeComponent(seg, 'subpath');
    if (decoded === '.' || decoded === '..' || decoded.includes('/')) {
      throw new ValidationError('PURL subpath contains invalid segment');
    }
    if (decoded.length > 0) {
      decodedSegments.push(decoded);
    }
  }
  return decodedSegments.length > 0 ? decodedSegments.join('/') : null;
}

function splitPurlStructure(rawPurl: string): {
  type: string;
  rawNamespace: string | null;
  rawName: string;
  rawVersion: string | null;
  qualifiers: Map<string, string>;
  subpath: string | null;
} {
  const trimmed = rawPurl.trim();
  if (!trimmed || trimmed.length > PKG_IDENTITY_BOUNDS.rawPurl || /[\u0000-\u001f]/.test(trimmed)) {
    throw new ValidationError(`PURL must be a non-empty string up to ${PKG_IDENTITY_BOUNDS.rawPurl} chars`);
  }
  const colonIdx = trimmed.indexOf(':');
  if (colonIdx <= 0 || trimmed.slice(0, colonIdx).toLowerCase() !== 'pkg') {
    throw new ValidationError('PURL must start with pkg: scheme');
  }
  let remainder = trimmed.slice(colonIdx + 1);
  if (remainder.startsWith('//')) {
    throw new ValidationError('PURL must not contain // authority after pkg:');
  }
  remainder = remainder.replace(/^\/+/, '');

  const hashIdx = remainder.indexOf('#');
  const rawSubpath = hashIdx >= 0 ? remainder.slice(hashIdx + 1) : null;
  if (hashIdx >= 0) {
    remainder = remainder.slice(0, hashIdx);
  }

  const queryIdx = remainder.indexOf('?');
  const rawQuery = queryIdx >= 0 ? remainder.slice(queryIdx + 1) : null;
  if (queryIdx >= 0) {
    remainder = remainder.slice(0, queryIdx);
  }

  const firstSlash = remainder.indexOf('/');
  if (firstSlash <= 0) {
    throw new ValidationError('PURL missing package type or name');
  }
  const type = remainder.slice(0, firstSlash).toLowerCase();
  if (!PURL_TYPE_PATTERN.test(type)) {
    throw new ValidationError(`Invalid PURL type: ${type}`);
  }
  const coordPart = remainder.slice(firstSlash + 1).replace(/^\/+|\/+$/g, '');
  if (!coordPart) {
    throw new ValidationError('PURL missing package coordinates');
  }

  const lastSlash = coordPart.lastIndexOf('/');
  const rawNamespace = lastSlash >= 0 ? coordPart.slice(0, lastSlash) : null;
  const nameAndVersion = lastSlash >= 0 ? coordPart.slice(lastSlash + 1) : coordPart;
  if (!nameAndVersion) {
    throw new ValidationError('PURL missing package name');
  }

  const atIdx = nameAndVersion.indexOf('@');
  if (atIdx === 0) {
    throw new ValidationError('Malformed package name starting with @ before /');
  }
  const rawNameEnc = atIdx >= 0 ? nameAndVersion.slice(0, atIdx) : nameAndVersion;
  const rawVerEnc = atIdx >= 0 ? nameAndVersion.slice(atIdx + 1) : null;
  if (rawVerEnc !== null && rawVerEnc.length === 0) {
    throw new ValidationError('PURL @ delimiter cannot have empty version');
  }

  return {
    type,
    rawNamespace,
    rawName: strictDecodeComponent(rawNameEnc, 'name'),
    rawVersion: rawVerEnc !== null ? strictDecodeComponent(rawVerEnc, 'version') : null,
    qualifiers: normalizeQualifierValues(parseQualifiers(rawQuery)),
    subpath: normalizeSubpath(rawSubpath),
  };
}

function normalizeEcosystemCoordinates(
  type: string,
  rawNamespace: string | null,
  rawName: string,
  rawVersion: string | null,
): {
  idNs: string | null;
  idName: string;
  idVer: string | null;
  purlNs: string | null;
  purlName: string;
  purlVer: string | null;
} {
  const decodedNs = rawNamespace
    ? rawNamespace
        .split('/')
        .filter((s) => s.length > 0)
        .map((s) => strictDecodeComponent(s, 'namespace'))
        .join('/')
    : null;

  if (!rawName) {
    throw new ValidationError('Package name is required');
  }
  if (!isSupportedEcosystem(type)) {
    return {
      idNs: decodedNs,
      idName: rawName,
      idVer: rawVersion,
      purlNs: decodedNs,
      purlName: rawName,
      purlVer: rawVersion,
    };
  }

  const spec = PINNED_PURL_TYPE_SPECS[type];
  if (spec.namespaceRequirement === 'prohibited' && decodedNs !== null) {
    throw new ValidationError(`PURL type ${type} prohibits namespaces`);
  }
  if (spec.namespaceRequirement === 'required' && !decodedNs) {
    throw new ValidationError(`PURL type ${type} requires a namespace`);
  }

  if (type === 'npm') {
    if (decodedNs && !decodedNs.startsWith('@')) {
      throw new ValidationError('npm scope namespace must start with @');
    }
    return {
      idNs: decodedNs,
      idName: rawName,
      idVer: rawVersion,
      purlNs: decodedNs,
      purlName: rawName,
      purlVer: rawVersion,
    };
  }
  if (type === 'pypi') {
    const normName = rawName.toLowerCase().replace(/[-_.]+/g, '-');
    const normVer = rawVersion ? rawVersion.toLowerCase() : null;
    return { idNs: null, idName: normName, idVer: normVer, purlNs: null, purlName: normName, purlVer: normVer };
  }
  if (type === 'golang') {
    return {
      idNs: decodedNs,
      idName: rawName,
      idVer: rawVersion,
      purlNs: decodedNs ? decodedNs.toLowerCase() : null,
      purlName: rawName.toLowerCase(),
      purlVer: rawVersion,
    };
  }
  if (type === 'oci') {
    if (rawName.includes('/')) {
      throw new ValidationError('OCI PURL name must not contain namespace slashes');
    }
    const normName = rawName.toLowerCase();
    const normVer = rawVersion ? rawVersion.toLowerCase() : null;
    return { idNs: null, idName: normName, idVer: normVer, purlNs: null, purlName: normName, purlVer: normVer };
  }
  return {
    idNs: decodedNs,
    idName: rawName,
    idVer: rawVersion,
    purlNs: decodedNs,
    purlName: rawName,
    purlVer: rawVersion,
  };
}

function buildRegistryAlias(
  type: string,
  registryOrigin: string,
  idNs: string | null,
  idName: string,
  idVer: string | null,
  subpath: string | null,
): string | null {
  if (type === 'npm') {
    const scope = idNs ? `${idNs.toLowerCase()}/` : '';
    return `npm:${registryOrigin}:${scope}${idName.toLowerCase()}@${idVer ?? ''}`;
  }
  if (type === 'golang') {
    return `golang:${registryOrigin}:${(idNs ?? '').toLowerCase()}/${idName.toLowerCase()}@${idVer ?? ''}#${subpath ?? ''}`;
  }
  if (type === 'nuget') {
    return `nuget:${registryOrigin}:${idName.toLowerCase()}@${(idVer ?? '').toLowerCase()}`;
  }
  if (type === 'cargo' && registryOrigin === 'https://crates.io') {
    return `cargo:crates.io:${idName.toLowerCase().replace(/-/g, '_')}@${idVer ?? ''}`;
  }
  return null;
}

function serializeCanonicalPurl(params: {
  type: string;
  purlNs: string | null;
  purlName: string;
  purlVer: string | null;
  qualifiers: ReadonlyMap<string, string>;
  subpath: string | null;
  useRepository: boolean;
}): string {
  const allowedTypeQuals = isSupportedEcosystem(params.type)
    ? new Set(PINNED_PURL_TYPE_SPECS[params.type].typeQualifiers)
    : null;
  const nsSegment = params.purlNs
    ? `${params.purlNs.split('/').map(encodeRfc3986Segment).join('/')}/`
    : '';
  const verSegment = params.purlVer !== null ? `@${encodeRfc3986Segment(params.purlVer)}` : '';

  const emittedQuals: string[] = [];
  for (const [k, v] of params.qualifiers.entries()) {
    if (k === 'repository_url' && !params.useRepository) {
      continue;
    }
    if (allowedTypeQuals && !UNIVERSAL_QUALIFIERS.has(k) && !allowedTypeQuals.has(k)) {
      continue;
    }
    emittedQuals.push(`${k}=${encodeRfc3986Segment(v)}`);
  }
  const qualSegment = emittedQuals.length > 0 ? `?${emittedQuals.join('&')}` : '';
  const subSegment = params.subpath
    ? `#${params.subpath.split('/').map(encodeRfc3986Segment).join('/')}`
    : '';

  return `pkg:${params.type}/${nsSegment}${encodeRfc3986Segment(params.purlName)}${verSegment}${qualSegment}${subSegment}`;
}

function buildCanonicalArtifactIdentityTuple(params: {
  type: string;
  registryOrigin: string;
  idNs: string | null;
  idName: string;
  idVer: string | null;
  digestAlg: string | null;
  digestHex: string | null;
  qualifiers: ReadonlyMap<string, string>;
  subpath: string | null;
}): string {
  if (params.type === 'oci') {
    const platformEntries: Array<[string, string]> = [];
    for (const key of OCI_PLATFORM_QUALIFIERS) {
      const val = params.qualifiers.get(key);
      if (val) {
        platformEntries.push([key, val.trim()]);
      }
    }
    // Digest is primary for OCI; mutable tags do not partition immutable image identity.
    return JSON.stringify([
      'purl:v1',
      'oci',
      params.registryOrigin,
      params.idName,
      `${params.digestAlg}:${params.digestHex}`,
      platformEntries,
      params.subpath,
    ]);
  }

  const entries = Array.from(params.qualifiers.entries()).map(([k, v]) => [k, v]);
  if (params.type === 'maven' && !params.qualifiers.has('type')) {
    entries.push(['type', 'jar']);
    entries.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
  }
  return JSON.stringify([
    'purl:v1',
    params.type,
    params.registryOrigin,
    params.idNs,
    params.idName,
    params.idVer,
    entries,
    params.subpath,
  ]);
}

function enforceNormalizedFieldBounds(fields: {
  ecosystem: string;
  namespace: string | null;
  packageName: string;
  versionString: string | null;
  registryOrigin: string;
  digestAlg: string | null;
  digestHex: string | null;
  registryAlias: string | null;
  canonicalPurl: string;
  canonicalArtifactIdentity: string;
  qualifiersJson: string | null;
}): void {
  if (fields.ecosystem.length > PKG_IDENTITY_BOUNDS.ecosystem) {
    throw new ValidationError(`ecosystem exceeds max length ${PKG_IDENTITY_BOUNDS.ecosystem}`);
  }
  if (fields.namespace && fields.namespace.length > PKG_IDENTITY_BOUNDS.namespace) {
    throw new ValidationError(`namespace exceeds max length ${PKG_IDENTITY_BOUNDS.namespace}`);
  }
  if (fields.packageName.length > PKG_IDENTITY_BOUNDS.packageName) {
    throw new ValidationError(`packageName exceeds max length ${PKG_IDENTITY_BOUNDS.packageName}`);
  }
  if (fields.versionString && fields.versionString.length > PKG_IDENTITY_BOUNDS.versionString) {
    throw new ValidationError(`versionString exceeds max length ${PKG_IDENTITY_BOUNDS.versionString}`);
  }
  if (fields.registryOrigin.length > PKG_IDENTITY_BOUNDS.registryOrigin) {
    throw new ValidationError(`registryOrigin exceeds max length ${PKG_IDENTITY_BOUNDS.registryOrigin}`);
  }
  if (fields.digestAlg && fields.digestAlg.length > PKG_IDENTITY_BOUNDS.digestAlg) {
    throw new ValidationError(`digestAlg exceeds max length ${PKG_IDENTITY_BOUNDS.digestAlg}`);
  }
  if (fields.digestHex && fields.digestHex.length > PKG_IDENTITY_BOUNDS.digestHex) {
    throw new ValidationError(`digestHex exceeds max length ${PKG_IDENTITY_BOUNDS.digestHex}`);
  }
  if (fields.registryAlias && fields.registryAlias.length > PKG_IDENTITY_BOUNDS.registryAlias) {
    throw new ValidationError(`registryAlias exceeds max length ${PKG_IDENTITY_BOUNDS.registryAlias}`);
  }
  if (fields.canonicalPurl.length > PKG_IDENTITY_BOUNDS.canonicalPurl) {
    throw new ValidationError(`canonicalPurl exceeds max length ${PKG_IDENTITY_BOUNDS.canonicalPurl}`);
  }
  if (fields.canonicalArtifactIdentity.length > PKG_IDENTITY_BOUNDS.canonicalArtifactIdentity) {
    throw new ValidationError(
      `canonicalArtifactIdentity exceeds max length ${PKG_IDENTITY_BOUNDS.canonicalArtifactIdentity}`,
    );
  }
  if (fields.qualifiersJson && fields.qualifiersJson.length > PKG_IDENTITY_BOUNDS.qualifiersJson) {
    throw new ValidationError(`qualifiersJson exceeds max length ${PKG_IDENTITY_BOUNDS.qualifiersJson}`);
  }
}

/**
 * Parses and normalizes an untrusted SBOM PURL into separated provenance, PURL,
 * and collision-safe SHA-256 identity fields. Requires version or valid immutable digest
 * for release-lot persistence unless allowUnpinnedReference is explicitly set.
 */
export function normalizePurlPackageIdentity(
  rawPurl: string,
  options?: { permitRepositoryUrlInCanonicalPurl?: boolean; allowUnpinnedReference?: boolean },
): NormalizedPackageIdentityInput {
  const parts = splitPurlStructure(rawPurl);
  const coords = normalizeEcosystemCoordinates(
    parts.type,
    parts.rawNamespace,
    parts.rawName,
    parts.rawVersion,
  );
  const reg = classifyRegistryOrigin(parts.type, parts.qualifiers);
  const spec = isSupportedEcosystem(parts.type) ? PINNED_PURL_TYPE_SPECS[parts.type] : undefined;
  const useRepository =
    options?.permitRepositoryUrlInCanonicalPurl ?? (spec ? spec.useRepository : false);

  const { digestAlg, digestHex } = extractDigest(parts.type, coords.idVer, reg.updatedQualifiers);
  if (parts.type !== 'oci' && !options?.allowUnpinnedReference && !coords.idVer && !digestHex) {
    throw new ValidationError(
      `Release-lot PURL for ${parts.type} requires an explicit version or valid immutable digest`,
    );
  }

  const versionForOci = parts.type === 'oci' ? `${digestAlg}:${digestHex}` : coords.idVer;
  const canonicalArtifactIdentity = buildCanonicalArtifactIdentityTuple({
    type: parts.type,
    registryOrigin: reg.registryOrigin,
    idNs: coords.idNs,
    idName: coords.idName,
    idVer: versionForOci,
    digestAlg,
    digestHex,
    qualifiers: reg.updatedQualifiers,
    subpath: parts.subpath,
  });

  const qualifiersObj: Record<string, string> = {};
  for (const [k, v] of reg.updatedQualifiers.entries()) {
    qualifiersObj[k] = v;
  }
  const qualifiersJson = reg.updatedQualifiers.size > 0 ? JSON.stringify(qualifiersObj) : null;

  const canonicalPurl = serializeCanonicalPurl({
    type: parts.type,
    purlNs: coords.purlNs,
    purlName: coords.purlName,
    purlVer: parts.type === 'oci' ? (coords.purlVer ?? `${digestAlg}:${digestHex}`) : coords.purlVer,
    qualifiers: reg.updatedQualifiers,
    subpath: parts.subpath,
    useRepository,
  });
  const registryAlias = buildRegistryAlias(
    parts.type,
    reg.registryOrigin,
    coords.idNs,
    coords.idName,
    coords.idVer,
    parts.subpath,
  );

  enforceNormalizedFieldBounds({
    ecosystem: parts.type,
    namespace: coords.idNs,
    packageName: coords.idName,
    versionString: versionForOci,
    registryOrigin: reg.registryOrigin,
    digestAlg,
    digestHex,
    registryAlias,
    canonicalPurl,
    canonicalArtifactIdentity,
    qualifiersJson,
  });

  return {
    identityKind: 'PURL',
    artifactKeySha256: computeSha256Hex(canonicalArtifactIdentity),
    canonicalArtifactIdentity,
    canonicalPurl,
    rawPurl: rawPurl.trim(),
    ecosystem: parts.type,
    namespace: coords.idNs,
    packageName: coords.idName,
    versionString: versionForOci,
    registryOrigin: reg.registryOrigin,
    registryTrust: reg.registryTrust,
    digestAlg,
    digestHex,
    qualifiersJson,
    registryAlias,
  };
}

/**
 * Builds a deterministic non-PURL identity for legacy components without fabricating a PURL.
 */
export function buildLegacyPackageIdentity(lot: ComponentLot): NormalizedPackageIdentityInput {
  if (!lot.id || !lot.partNumber) {
    throw new ValidationError('Legacy component lot requires id and partNumber');
  }
  const canonicalArtifactIdentity = JSON.stringify(['legacy:v1', lot.id]);
  return {
    identityKind: 'LEGACY_COMPONENT',
    artifactKeySha256: computeSha256Hex(canonicalArtifactIdentity),
    canonicalArtifactIdentity,
    canonicalPurl: null,
    rawPurl: null,
    ecosystem: 'legacy',
    namespace: null,
    packageName: lot.partNumber,
    versionString: lot.firmwareVersion ?? null,
    registryOrigin: 'UNSPECIFIED',
    registryTrust: 'UNKNOWN',
    digestAlg: null,
    digestHex: null,
    qualifiersJson: null,
    registryAlias: null,
  };
}

/**
 * Generates a deterministic project-scoped lot ID from canonical artifact identity
 * so retries after partial identity write reconcile the same lot row cleanly.
 */
export function buildScopedPackageLotId(projectKey: string, canonicalArtifactIdentity: string): string {
  const hash = computeSha256Hex(`${projectKey}:${canonicalArtifactIdentity}`).slice(0, 20);
  const scopeSlug = projectKey.toLowerCase().replace(/[^a-z0-9_]/g, '').slice(0, 12);
  return `lot-${scopeSlug}-${hash}`;
}
