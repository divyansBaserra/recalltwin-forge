import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { WebTriggerRequest, webTrigger } from '@forge/api';
import { kvs } from '@forge/kvs';
import { Assembly, ComponentLot, LotStatus, Supplier } from '../domain/types';
import {
  assertLotStatus,
  assertNonEmptyText,
  assertPositiveNumber,
  assertSafeId,
  normalizeProjectKey,
  ValidationError,
} from '../domain/validation';
import {
  loadGraphDataset,
  recordAuditEvent,
  upsertAssembly,
  upsertEdge,
  upsertLot,
  upsertSupplier,
} from '../storage/repository';
import { syncLotsToTeamworkGraph } from '../services/twgService';
import { ingestCycloneDxSbom, MAX_SBOM_RAW_BODY_BYTES, PartialSbomIngestionError } from '../services/sbomIngestService';

const SBOM_SECRET_KVS_KEY = 'sbom:ingestSecret';
const SBOM_META_KVS_KEY = 'sbom:ingestMeta';
const MAX_BODY_BYTES = MAX_SBOM_RAW_BODY_BYTES;
const MAX_COMPONENTS_PER_WEBHOOK = 10;

export interface SbomWebhookConfig {
  url: string | null;
  tokenPreview: string;
  token?: string;
  configured?: boolean;
  configuredAt?: string | null;
}

function slugId(prefix: string, raw: string): string {
  const normalized = raw.trim().toLowerCase();
  const clean = normalized.replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 18);
  const hash = createHash('sha256').update(normalized).digest('hex').slice(0, 6);
  return `${prefix}-${clean || 'pkg'}-${hash}`;
}

export type SbomStaticOutputKey = 'ok' | 'bad-request' | 'unauthorized' | 'method-not-allowed' | 'error';

export interface StaticWebTriggerResult {
  outputKey: SbomStaticOutputKey;
}

function staticResult(outputKey: SbomStaticOutputKey): StaticWebTriggerResult {
  return { outputKey };
}

function verifyWebhookToken(expected: string, candidate: string): boolean {
  const a = Buffer.from(expected, 'utf8');
  const b = Buffer.from(candidate, 'utf8');
  if (a.length === 0 || a.length !== b.length) {
    return false;
  }
  return timingSafeEqual(a, b);
}

function requireSbomProjectScope(projectKey: unknown): string {
  if (typeof projectKey !== 'string' || projectKey.trim().length === 0) {
    throw new ValidationError('Valid Jira projectKey is required for SBOM webhook credentials');
  }
  const scope = normalizeProjectKey(projectKey);
  if (scope === 'GLOBAL') {
    throw new ValidationError('Valid non-GLOBAL Jira projectKey is required for SBOM webhook credentials');
  }
  return scope;
}

function sbomSecretKvsKey(scope: string): string {
  return `${SBOM_SECRET_KVS_KEY}:${scope}`;
}

function sbomMetaKvsKey(scope: string): string {
  return `${SBOM_META_KVS_KEY}:${scope}`;
}

function normalizeValidIso(raw: unknown): string | null {
  if (typeof raw !== 'string' || !raw.trim()) return null;
  const ms = Date.parse(raw);
  return Number.isNaN(ms) ? null : raw;
}

function parseTokenProjectPrefix(candidate: string): string | null {
  const dotIdx = candidate.indexOf('.');
  if (dotIdx <= 0) {
    return null;
  }
  const scope = candidate.slice(0, dotIdx);
  const rawSecret = candidate.slice(dotIdx + 1);
  if (rawSecret.length < 24 || scope === 'GLOBAL' || !/^[A-Z0-9][A-Z0-9_]{0,19}$/.test(scope)) {
    return null;
  }
  return scope;
}

function formatTokenPreview(secret: string): string {
  const headLen = Math.min(8, Math.max(4, secret.indexOf('.') + 5));
  return `${secret.slice(0, headLen)}...${secret.slice(-4)}`;
}

async function resolveWebhookUrl(): Promise<string | null> {
  try {
    const existingUrls = await webTrigger.queryUrls('recalltwin-sbom-ingest');
    return existingUrls[0]?.url ?? (await webTrigger.getUrl('recalltwin-sbom-ingest'));
  } catch {
    return null;
  }
}

export async function getOrCreateSbomSecret(
  forceRotate: boolean = false,
  projectKey?: string,
): Promise<string> {
  const scope = requireSbomProjectScope(projectKey);
  const key = sbomSecretKvsKey(scope);
  if (!forceRotate) {
    const existing = await kvs.getSecret<string>(key);
    if (typeof existing === 'string' && existing.startsWith(`${scope}.`) && existing.length >= scope.length + 25) {
      return existing;
    }
  }
  const secret = `${scope}.${randomBytes(24).toString('hex')}`;
  const configuredAt = new Date().toISOString();
  await kvs.setSecret(key, secret);
  await Promise.resolve(kvs.set(sbomMetaKvsKey(scope), { configuredAt })).catch(() => {});
  return secret;
}

export async function peekSbomWebhookConfig(projectKey: string): Promise<SbomWebhookConfig> {
  const scope = requireSbomProjectScope(projectKey);
  const [existing, meta, url] = await Promise.all([
    kvs.getSecret<string>(sbomSecretKvsKey(scope)),
    Promise.resolve(kvs.get<{ configuredAt?: unknown }>(sbomMetaKvsKey(scope))).catch(() => null),
    resolveWebhookUrl(),
  ]);
  const hasSecret =
    typeof existing === 'string' && existing.startsWith(`${scope}.`) && existing.length >= scope.length + 25;
  return {
    url,
    configured: hasSecret,
    configuredAt: hasSecret ? normalizeValidIso(meta?.configuredAt) : null,
    tokenPreview: hasSecret
      ? formatTokenPreview(existing)
      : 'Not configured (click Reveal token or Rotate secret to provision)',
  };
}

export async function getSbomWebhookConfig(
  includeSecret: boolean = false,
  forceRotate: boolean = false,
  projectKey?: string,
): Promise<SbomWebhookConfig> {
  const scope = requireSbomProjectScope(projectKey);
  const secret = await getOrCreateSbomSecret(forceRotate, scope);
  const [url, meta] = await Promise.all([
    resolveWebhookUrl(),
    Promise.resolve(kvs.get<{ configuredAt?: unknown }>(sbomMetaKvsKey(scope))).catch(() => null),
  ]);
  return {
    url,
    configured: true,
    configuredAt: normalizeValidIso(meta?.configuredAt),
    tokenPreview: formatTokenPreview(secret),
    ...(includeSecret ? { token: secret } : {}),
  };
}

function readHeaderValue(headers: Record<string, string[]>, name: string): string {
  const target = name.toLowerCase();
  for (const [k, vals] of Object.entries(headers ?? {})) {
    if (k.toLowerCase() === target && Array.isArray(vals) && vals.length > 0) {
      return String(vals[0] ?? '').trim();
    }
  }
  return '';
}

interface NormalizedPackageAlert {
  lotCode: string;
  packageName: string;
  packageTitle: string;
  version: string;
  status: LotStatus;
  registryName: string;
  serviceName?: string;
  deployments: number;
  costPerNodeUsd: number;
  cveId?: string;
}

export function normalizeSbomWebhookPayload(raw: unknown): {
  projectKey: string;
  items: NormalizedPackageAlert[];
} {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new ValidationError('Webhook payload must be a JSON object');
  }
  const obj = raw as Record<string, unknown>;
  const projectKey = requireSbomProjectScope(obj.projectKey);

  const rawList: unknown[] = Array.isArray(obj.components)
    ? obj.components.slice(0, MAX_COMPONENTS_PER_WEBHOOK)
    : [obj];

  const items: NormalizedPackageAlert[] = [];
  for (const rawEntry of rawList) {
    if (!rawEntry || typeof rawEntry !== 'object' || Array.isArray(rawEntry)) {
      throw new ValidationError('Each SBOM package entry must be a JSON object');
    }
    const entry = rawEntry as Record<string, unknown>;
    const pkg = assertNonEmptyText(entry.packageName ?? entry.name ?? entry.partNumber, 'packageName', 64);
    if (entry.version !== undefined && typeof entry.version !== 'string') {
      throw new ValidationError('version must be a string');
    }
    const ver = typeof entry.version === 'string' && entry.version.trim()
      ? entry.version.trim().slice(0, 32)
      : 'latest';
    const rawCode = entry.lotCode ?? entry.releaseCode ?? `${pkg.replace(/[^A-Za-z0-9]/g, '').toUpperCase().slice(0, 8)}-${ver.replace(/[^A-Za-z0-9]/g, '').slice(0, 6)}`;
    const lotCode = assertSafeId(assertNonEmptyText(rawCode, 'lotCode', 48), 'lotCode');
    const title = assertNonEmptyText(entry.packageTitle ?? entry.description ?? `${pkg} ${ver}`, 'packageTitle', 120);
    if (entry.status !== undefined && typeof entry.status !== 'string') {
      throw new ValidationError('status must be a string');
    }
    const rawStatus = typeof entry.status === 'string' ? entry.status.toUpperCase() : 'QUARANTINED';
    const status = assertLotStatus(rawStatus);
    const registryName = assertNonEmptyText(entry.registryName ?? obj.registryName ?? 'CI/CD SBOM Feed', 'registryName', 80);
    const serviceName = typeof (entry.serviceName ?? obj.serviceName) === 'string'
      ? String(entry.serviceName ?? obj.serviceName).trim().slice(0, 100)
      : undefined;
    const deployments = Math.round(assertPositiveNumber(entry.deployments ?? entry.unitCount ?? 120, 'deployments', 1_000_000));
    const costPerNodeUsd = assertPositiveNumber(entry.costPerNodeUsd ?? entry.unitCostUsd ?? 140, 'costPerNodeUsd', 1_000_000);
    const cveId = typeof entry.cveId === 'string' && entry.cveId.trim() ? entry.cveId.trim().slice(0, 40) : undefined;

    items.push({
      lotCode,
      packageName: pkg,
      packageTitle: title,
      version: ver,
      status,
      registryName,
      serviceName: serviceName || undefined,
      deployments,
      costPerNodeUsd,
      cveId,
    });
  }

  if (items.length === 0) {
    throw new ValidationError('At least one valid package entry is required');
  }
  return { projectKey, items };
}

function isCycloneDxOrStandardSbomCandidate(parsed: unknown): boolean {
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return false;
  }
  const obj = parsed as Record<string, unknown>;
  return (
    obj.bomFormat !== undefined ||
    obj.specVersion !== undefined ||
    obj.spdxVersion !== undefined ||
    obj.SPDXID !== undefined ||
    obj.metadata !== undefined ||
    obj.dependencies !== undefined
  );
}

/**
 * Signed Forge Web Trigger ingesting automated CycloneDX 1.4-1.6 JSON SBOMs or legacy alerts.
 */
export async function ingestSbomWebhook(req: WebTriggerRequest): Promise<StaticWebTriggerResult> {
  try {
    if (req.method !== 'POST') {
      return staticResult('method-not-allowed');
    }
    if (
      typeof req.body !== 'string' ||
      req.body.length === 0 ||
      Buffer.byteLength(req.body, 'utf8') > MAX_BODY_BYTES
    ) {
      return staticResult('bad-request');
    }

    const authHeader = readHeaderValue(req.headers, 'authorization');
    const bearerToken = authHeader.toLowerCase().startsWith('bearer ') ? authHeader.slice(7).trim() : '';
    const customToken = readHeaderValue(req.headers, 'x-recalltwin-token');
    const candidate = customToken || bearerToken;
    const tokenScope = parseTokenProjectPrefix(candidate);
    if (!tokenScope) {
      return staticResult('unauthorized');
    }
    const expectedSecret = await kvs.getSecret<string>(sbomSecretKvsKey(tokenScope));
    if (typeof expectedSecret !== 'string' || !verifyWebhookToken(expectedSecret, candidate)) {
      return staticResult('unauthorized');
    }

    let projectKey = tokenScope;
    const createdLots: ComponentLot[] = [];
    try {
      const parsed = JSON.parse(req.body) as unknown;
      if (isCycloneDxOrStandardSbomCandidate(parsed)) {
        const obj = parsed as Record<string, unknown>;
        if (obj.projectKey !== undefined) {
          const declared = requireSbomProjectScope(obj.projectKey);
          if (declared !== tokenScope) {
            return staticResult('unauthorized');
          }
        }
        try {
          await ingestCycloneDxSbom({
            projectKey: tokenScope,
            actorId: 'ci-sbom-webhook',
            rawBody: req.body,
          });
          return staticResult('ok');
        } catch (err) {
          if (err instanceof PartialSbomIngestionError) {
            if (
              err.committedComponents === 0 &&
              err.committedEdges === 0 &&
              err.causeError instanceof ValidationError
            ) {
              return staticResult('bad-request');
            }
            return staticResult('error');
          }
          if (err instanceof ValidationError || err instanceof SyntaxError) {
            return staticResult('bad-request');
          }
          return staticResult('error');
        }
      }

      const normalized = normalizeSbomWebhookPayload(parsed);
      if (normalized.projectKey !== tokenScope) {
        return staticResult('unauthorized');
      }
      projectKey = normalized.projectKey;
      const items = normalized.items;
      const dataset = await loadGraphDataset(items[0].lotCode, projectKey);
      const knownSuppliers = new Map(dataset.suppliers.map((s) => [s.name.toLowerCase(), s.id]));
      const knownServices = new Map(dataset.assemblies.map((a) => [a.name.toLowerCase(), a.id]));

      for (const item of items) {
        let supplierId = knownSuppliers.get(item.registryName.toLowerCase());
        if (!supplierId) {
          supplierId = slugId('sup', projectKey === 'GLOBAL' ? item.registryName : `${projectKey}:${item.registryName}`);
          const sup: Supplier = {
            id: supplierId,
            name: item.registryName,
            tier: 'TIER_1',
            region: 'ci-ingest',
            riskRating: 65,
            maxWeeklyCapacityUnits: 800,
          };
          await upsertSupplier(sup, projectKey);
          knownSuppliers.set(item.registryName.toLowerCase(), supplierId);
        }

        const lotId = slugId('lot', projectKey === 'GLOBAL' ? item.lotCode : `${projectKey}:${item.lotCode}`);
        const lot: ComponentLot = {
          id: lotId,
          lotCode: item.lotCode,
          partNumber: item.packageName,
          partName: item.packageTitle,
          supplierId,
          firmwareVersion: item.version,
          status: item.status,
          unitCount: item.deployments,
          unitCostUsd: item.costPerNodeUsd,
        };
        await upsertLot(lot, projectKey);
        await upsertEdge({ sourceId: supplierId, targetId: lotId, relation: 'SUPPLIES' }, projectKey);

        if (item.serviceName) {
          let asmId = knownServices.get(item.serviceName.toLowerCase());
          if (!asmId) {
            asmId = slugId('asm', projectKey === 'GLOBAL' ? item.serviceName : `${projectKey}:${item.serviceName}`);
            const asm: Assembly = {
              id: asmId,
              name: item.serviceName,
              productLine: 'CI/CD Monitored Services',
              regulatedStandard: 'SOC2_TYPE_II',
              slaPenaltyPerDayUsd: 15000,
              lotIds: [lotId],
            };
            await upsertAssembly(asm, projectKey);
            knownServices.set(item.serviceName.toLowerCase(), asmId);
          }
          await upsertEdge({ sourceId: lotId, targetId: asmId, relation: 'INSTALLED_IN' }, projectKey);
        }

        await recordAuditEvent(
          lotId,
          'ci-sbom-webhook',
          'SBOM_INGESTED',
          `Ingested ${item.lotCode} (${item.packageName}@${item.version})${item.cveId ? ` [${item.cveId}]` : ''} as ${item.status}`,
          projectKey,
        );
        createdLots.push(lot);
      }

      const refreshed = await loadGraphDataset(createdLots[0]?.id ?? items[0].lotCode, projectKey);
      await syncLotsToTeamworkGraph(createdLots, refreshed, projectKey);
      return staticResult('ok');
    } catch (err) {
      if (createdLots.length > 0) {
        console.warn('[RecallTwin] SBOM batch ingestion aborted after partial writes', {
          projectKey,
          committedLots: createdLots.map((l) => l.lotCode),
          reason: err instanceof Error ? err.message : 'unknown error',
        });
      }
      if (err instanceof ValidationError || err instanceof SyntaxError) {
        return staticResult('bad-request');
      }
      return staticResult('error');
    }
  } catch (err) {
    if (err instanceof ValidationError || err instanceof SyntaxError) {
      return staticResult('bad-request');
    }
    return staticResult('error');
  }
}
