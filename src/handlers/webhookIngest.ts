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

const SBOM_SECRET_KVS_KEY = 'sbom:ingestSecret';
const MAX_BODY_BYTES = 65_536;
const MAX_COMPONENTS_PER_WEBHOOK = 10;

export interface SbomWebhookConfig {
  url: string | null;
  tokenPreview: string;
  token?: string;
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

export async function getOrCreateSbomSecret(forceRotate: boolean = false): Promise<string> {
  if (!forceRotate) {
    const existing = await kvs.getSecret<string>(SBOM_SECRET_KVS_KEY);
    if (typeof existing === 'string' && existing.length >= 24) {
      return existing;
    }
  }
  const secret = randomBytes(24).toString('hex');
  await kvs.setSecret(SBOM_SECRET_KVS_KEY, secret);
  return secret;
}

export async function getSbomWebhookConfig(
  includeSecret: boolean = false,
  forceRotate: boolean = false,
): Promise<SbomWebhookConfig> {
  const secret = await getOrCreateSbomSecret(forceRotate);
  let url: string | null = null;
  try {
    const existingUrls = await webTrigger.queryUrls('recalltwin-sbom-ingest');
    url = existingUrls[0]?.url ?? (await webTrigger.getUrl('recalltwin-sbom-ingest'));
  } catch {
    url = null;
  }
  return {
    url,
    tokenPreview: `${secret.slice(0, 4)}...${secret.slice(-4)}`,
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
  if (!raw || typeof raw !== 'object') {
    throw new ValidationError('Webhook payload must be a JSON object');
  }
  const obj = raw as Record<string, unknown>;
  const projectKey = normalizeProjectKey(obj.projectKey);

  const rawList: Array<Record<string, unknown>> = Array.isArray(obj.components)
    ? (obj.components.slice(0, MAX_COMPONENTS_PER_WEBHOOK) as Array<Record<string, unknown>>)
    : [obj];

  const items: NormalizedPackageAlert[] = [];
  for (const entry of rawList) {
    if (!entry || typeof entry !== 'object') continue;
    const pkg = assertNonEmptyText(entry.packageName ?? entry.name ?? entry.partNumber, 'packageName', 64);
    const ver = typeof entry.version === 'string' && entry.version.trim()
      ? entry.version.trim().slice(0, 32)
      : 'latest';
    const rawCode = entry.lotCode ?? entry.releaseCode ?? `${pkg.replace(/[^A-Za-z0-9]/g, '').toUpperCase().slice(0, 8)}-${ver.replace(/[^A-Za-z0-9]/g, '').slice(0, 6)}`;
    const lotCode = assertSafeId(assertNonEmptyText(rawCode, 'lotCode', 48), 'lotCode');
    const title = assertNonEmptyText(entry.packageTitle ?? entry.description ?? `${pkg} ${ver}`, 'packageTitle', 120);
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

/**
 * Signed Forge Web Trigger ingesting automated CI/CD, Dependabot, or CycloneDX package alerts.
 */
export async function ingestSbomWebhook(req: WebTriggerRequest): Promise<StaticWebTriggerResult> {
  try {
    if (req.method !== 'POST') {
      return staticResult('method-not-allowed');
    }
    if (typeof req.body !== 'string' || req.body.length === 0 || req.body.length > MAX_BODY_BYTES) {
      return staticResult('bad-request');
    }

    const expectedSecret = await getOrCreateSbomSecret(false);
    const authHeader = readHeaderValue(req.headers, 'authorization');
    const bearerToken = authHeader.toLowerCase().startsWith('bearer ') ? authHeader.slice(7).trim() : '';
    const customToken = readHeaderValue(req.headers, 'x-recalltwin-token');
    const candidate = customToken || bearerToken;

    if (!verifyWebhookToken(expectedSecret, candidate)) {
      return staticResult('unauthorized');
    }

    const parsed = JSON.parse(req.body) as unknown;
    const { projectKey, items } = normalizeSbomWebhookPayload(parsed);
    const dataset = await loadGraphDataset(items[0].lotCode, projectKey);
    const knownSuppliers = new Map(dataset.suppliers.map((s) => [s.name.toLowerCase(), s.id]));
    const knownServices = new Map(dataset.assemblies.map((a) => [a.name.toLowerCase(), a.id]));

    const createdLots: ComponentLot[] = [];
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
    await syncLotsToTeamworkGraph(createdLots, refreshed);
    return staticResult('ok');
  } catch (err) {
    if (err instanceof ValidationError || err instanceof SyntaxError) {
      return staticResult('bad-request');
    }
    return staticResult('error');
  }
}
