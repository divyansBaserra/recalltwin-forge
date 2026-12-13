import { createHash } from 'node:crypto';
import { parseCycloneDxDocument } from '../domain/cyclonedx';
import { ApplicabilityStatus, ComponentLot, CycloneDxAnalysisState, FixProvenance, MatchConfidence, SbomLifecycleState } from '../domain/types';
import { evaluateCycloneDxPackageFinding } from '../domain/versionMatcher';
import { assertNonEmptyText, ValidationError } from '../domain/validation';
import {
  assertExplicitProjectScope,
  createOrBeginSbomDocument,
  ensureScopedEdgesWithEvidenceBatch,
  findProjectAssemblyByName,
  findProjectPackageIdentitiesByHashes,
  getProjectComponentLotsByIds,
  persistVerifiedSbomComponentLotAndIdentity,
  recordAuditEvent,
  SbomAlreadyCompletedError,
  updateSbomDocumentLifecycle,
  upsertAdvisory,
  upsertAssembly,
  upsertFindingObservationsBatch,
  upsertPackageFinding,
  upsertSbomComponentMembershipsBatch,
  upsertSupplier,
} from '../storage/repository';
import { ensureSbomSchemaReady } from '../storage/schema';

export const MAX_SBOM_RAW_BODY_BYTES = 65_536;

export class PartialSbomIngestionError extends Error {
  readonly sbomId: string;
  readonly projectKey: string;
  readonly lifecycleState: Extract<SbomLifecycleState, 'PARTIAL' | 'FAILED'>;
  readonly committedComponents: number;
  readonly committedEdges: number;
  readonly causeError: unknown;

  constructor(
    sbomId: string,
    projectKey: string,
    lifecycleState: Extract<SbomLifecycleState, 'PARTIAL' | 'FAILED'>,
    committedComponents: number,
    committedEdges: number,
    causeError: unknown,
  ) {
    const reason = causeError instanceof Error ? causeError.message : 'unexpected failure';
    super(
      `CycloneDX ingestion ${lifecycleState} for ${projectKey}/${sbomId} (${committedComponents} components, ${committedEdges} edges): ${reason}`,
    );
    this.name = 'PartialSbomIngestionError';
    this.sbomId = sbomId;
    this.projectKey = projectKey;
    this.lifecycleState = lifecycleState;
    this.committedComponents = committedComponents;
    this.committedEdges = committedEdges;
    this.causeError = causeError;
  }
}

export interface CycloneDxIngestResult {
  status: 'INGESTED' | 'RETRY_COMPLETED' | 'SKIPPED_COMPLETED';
  sbomId: string;
  projectKey: string;
  lifecycleState: SbomLifecycleState;
  componentCount: number;
  edgeCount: number;
  advisoryCount?: number;
  findingCount?: number;
  createdLotIds: string[];
  reusedLotIds: string[];
}

function buildScopedCycloneDxSupplierId(scope: string): string {
  const slug = scope.toLowerCase().replace(/[^a-z0-9_]/g, '').slice(0, 12);
  const hash = createHash('sha256').update(scope, 'utf8').digest('hex').slice(0, 12);
  return `sup-${slug || 'proj'}-${hash}-cdx`;
}

function buildScopedServiceAssemblyId(scope: string, name: string): string {
  const slug = scope.toLowerCase().replace(/[^a-z0-9_]/g, '').slice(0, 12);
  const hash = createHash('sha256').update(`${scope}:${name.toLowerCase()}`, 'utf8').digest('hex').slice(0, 16);
  return `asm-${slug}-${hash}`;
}

function buildScopedSbomLotCode(name: string, artifactKeySha256: string): string {
  const clean = name.toUpperCase().replace(/[^A-Z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 20);
  return `CDX-${clean || 'PKG'}-${artifactKeySha256.slice(0, 12).toUpperCase()}`;
}

/**
 * Ingests an offline CycloneDX 1.4-1.6 JSON SBOM under strict raw UTF-8 byte limits,
 * explicit non-GLOBAL project isolation, package identity deduplication, edge provenance,
 * and lifecycle-tracked retry recovery.
 */
export async function ingestCycloneDxSbom(input: {
  projectKey: string;
  actorId: string;
  rawBody: string;
}): Promise<CycloneDxIngestResult> {
  const scope = assertExplicitProjectScope(input.projectKey);
  const actor = assertNonEmptyText(input.actorId, 'actorId', 128);
  if (typeof input.rawBody !== 'string' || input.rawBody.length === 0) {
    throw new ValidationError('SBOM payload must be a non-empty JSON string');
  }
  const utf8Bytes = Buffer.byteLength(input.rawBody, 'utf8');
  if (utf8Bytes > MAX_SBOM_RAW_BODY_BYTES) {
    throw new ValidationError(`SBOM payload exceeds raw UTF-8 limit of ${MAX_SBOM_RAW_BODY_BYTES} bytes`);
  }

  let parsedJson: unknown;
  try {
    parsedJson = JSON.parse(input.rawBody) as unknown;
  } catch {
    throw new ValidationError('Invalid JSON syntax in CycloneDX SBOM payload');
  }

  const parsed = parseCycloneDxDocument(parsedJson);
  if (parsed.declaredProjectKey !== undefined) {
    const declaredScope = assertExplicitProjectScope(parsed.declaredProjectKey);
    if (declaredScope !== scope) {
      throw new ValidationError('SBOM payload projectKey conflicts with authorized project scope');
    }
  }

  const payloadSha256 = createHash('sha256').update(Buffer.from(input.rawBody, 'utf8')).digest('hex');
  await ensureSbomSchemaReady();
  const docState = await createOrBeginSbomDocument({
    projectKey: scope,
    specVersion: parsed.specVersion,
    serialNumber: parsed.serialNumber,
    bomVersion: parsed.bomVersion,
    payloadSha256,
    componentCount: parsed.components.length,
    edgeCount: parsed.dependencies.length,
    ingestedBy: actor,
  });

  if (docState.action === 'ALREADY_COMPLETED') {
    return {
      status: 'SKIPPED_COMPLETED',
      sbomId: docState.doc.id,
      projectKey: scope,
      lifecycleState: 'COMPLETED',
      componentCount: docState.doc.componentCount,
      edgeCount: docState.doc.edgeCount,
      createdLotIds: [],
      reusedLotIds: [],
    };
  }

  let committedComponents = 0;
  let committedEdges = 0;
  let persistedAdvisories = 0;
  let persistedFindings = 0;
  const createdLotIds: string[] = [];
  const reusedLotIds: string[] = [];

  try {
    const supplierId = buildScopedCycloneDxSupplierId(scope);
    await upsertSupplier(
      {
        id: supplierId,
        name: 'CycloneDX SBOM Import',
        tier: 'TIER_1',
        region: 'sbom-offline',
        riskRating: 40,
        maxWeeklyCapacityUnits: 1000,
      },
      scope,
    );

    const bomRefToNodeId = new Map<string, string>();
    const bomRefToPackageComponent = new Map<
      string,
      { lotId: string; ecosystem: string; versionString: string | null }
    >();
    if (parsed.serviceRoot) {
      const existingAsm = await findProjectAssemblyByName(parsed.serviceRoot.name, scope);
      const asmId = existingAsm?.id ?? buildScopedServiceAssemblyId(scope, parsed.serviceRoot.name);
      if (!existingAsm) {
        await upsertAssembly(
          {
            id: asmId,
            name: parsed.serviceRoot.name,
            productLine: 'CycloneDX Monitored Services',
            regulatedStandard: 'SOC2_TYPE_II',
            slaPenaltyPerDayUsd: 15000,
            lotIds: [],
          },
          scope,
        );
      }
      if (parsed.serviceRoot.bomRef) {
        bomRefToNodeId.set(parsed.serviceRoot.bomRef, asmId);
      }
    }

    const expectedIdentities = new Map<string, string>();
    for (const comp of parsed.components) {
      expectedIdentities.set(comp.identity.artifactKeySha256, comp.identity.canonicalArtifactIdentity);
    }
    const identitiesByHash = await findProjectPackageIdentitiesByHashes(expectedIdentities, scope);
    const existingLotIds = Array.from(
      new Set(Array.from(identitiesByHash.values()).map((entry) => entry.lotId)),
    );
    const lotsById = await getProjectComponentLotsByIds(existingLotIds, scope);

    const membershipEntries: Array<{
      sbomId: string;
      lotId: string;
      bomRef: string | null;
      slotIndex: number;
      componentRole: 'ROOT' | 'COMPONENT';
      componentType: string;
      rawPurl: string | null;
    }> = [];

    for (let idx = 0; idx < parsed.components.length; idx += 1) {
      const comp = parsed.components[idx];
      const existingIdentity = identitiesByHash.get(comp.identity.artifactKeySha256) ?? null;
      const existingLot: ComponentLot | null = existingIdentity
        ? (lotsById.get(existingIdentity.lotId) ?? null)
        : null;

      const partNumberRaw = comp.identity.namespace
        ? `${comp.identity.namespace}/${comp.identity.packageName}`
        : comp.identity.packageName;
      const partNumber = partNumberRaw.slice(0, 64) || 'package';
      const verLabel = comp.identity.versionString ?? comp.version;
      const partName = `${comp.identity.ecosystem}:${comp.name}${verLabel ? `@${verLabel}` : ''}`.slice(0, 128);
      const lotCode = existingLot
        ? existingLot.lotCode
        : buildScopedSbomLotCode(comp.name, comp.identity.artifactKeySha256);

      const resolved = await persistVerifiedSbomComponentLotAndIdentity({
        lotInput: {
          lotCode,
          partNumber,
          partName,
          supplierId: existingLot?.supplierId ?? supplierId,
          firmwareVersion: verLabel ? verLabel.slice(0, 64) : existingLot?.firmwareVersion,
          // Preserve manual quarantine / risk holds; never auto-quarantine or downgrade.
          status: existingLot?.status ?? 'CLEARED',
          unitCount: existingLot?.unitCount ?? 1,
          unitCostUsd: existingLot?.unitCostUsd ?? 1,
        },
        identity: comp.identity,
        projectKey: scope,
        existingIdentity,
        existingLot,
      });

      identitiesByHash.set(comp.identity.artifactKeySha256, resolved.identity);
      lotsById.set(resolved.lot.id, resolved.lot);

      if (resolved.resolution === 'CREATED') {
        createdLotIds.push(resolved.lot.id);
      } else {
        reusedLotIds.push(resolved.lot.id);
      }

      membershipEntries.push({
        sbomId: docState.doc.id,
        lotId: resolved.lot.id,
        bomRef: comp.bomRef,
        slotIndex: idx,
        componentRole: comp.role,
        componentType: comp.componentType,
        rawPurl: comp.identity.rawPurl,
      });

      if (comp.bomRef) {
        bomRefToNodeId.set(comp.bomRef, resolved.lot.id);
        bomRefToPackageComponent.set(comp.bomRef, {
          lotId: resolved.lot.id,
          ecosystem: resolved.identity.ecosystem,
          versionString: resolved.identity.versionString ?? comp.version,
        });
      }
    }

    await upsertSbomComponentMembershipsBatch(membershipEntries, scope);
    committedComponents = membershipEntries.length;

    const edgesToPersist: Array<{ sourceId: string; targetId: string; relation: 'INSTALLED_IN' }> = [];
    for (const dep of parsed.dependencies) {
      const parentNodeId = bomRefToNodeId.get(dep.parentBomRef);
      const depLotId = bomRefToNodeId.get(dep.dependencyBomRef);
      if (!parentNodeId || !depLotId) {
        throw new ValidationError(
          `Unable to resolve CycloneDX dependency bom-refs (${dep.parentBomRef} -> ${dep.dependencyBomRef})`,
        );
      }
      edgesToPersist.push({ sourceId: depLotId, targetId: parentNodeId, relation: 'INSTALLED_IN' });
    }
    committedEdges = await ensureScopedEdgesWithEvidenceBatch(edgesToPersist, docState.doc.id, scope);

    if (parsed.vulnerabilities.length > 0) {
      for (const vuln of parsed.vulnerabilities) {
        for (const affect of vuln.affects) {
          if (!bomRefToPackageComponent.has(affect.targetBomRef)) {
            throw new ValidationError(
              `Vulnerability ${vuln.primaryId} affects unknown or non-package bom-ref: ${affect.targetBomRef}`,
            );
          }
        }
      }

      const observationsToPersist: Array<{
        findingId: string;
        sbomId: string;
        lotId: string;
        advisoryId: string;
        applicabilityStatus: ApplicabilityStatus;
        matchConfidence: MatchConfidence;
        analysisState: CycloneDxAnalysisState | null;
        affectedRangeRaw: string | null;
        fixedVersion: string | null;
        fixProvenance: FixProvenance;
      }> = [];

      for (const vuln of parsed.vulnerabilities) {
        const advisory = await upsertAdvisory(
          {
            advisoryKeySha256: vuln.advisoryKeySha256,
            sourceName: vuln.sourceName,
            primaryId: vuln.primaryId,
            sourceUrl: vuln.sourceUrl,
            aliases: vuln.aliases,
            primarySeverity: vuln.primarySeverity,
            cvssVersion: vuln.cvssVersion,
            cvssScore: vuln.cvssScore,
            cvssVector: vuln.cvssVector,
            ratings: vuln.ratings,
            cwes: vuln.cwes,
            summary: vuln.summary,
            description: vuln.description,
            references: vuln.references,
            recommendationText: vuln.recommendationText,
            publishedAt: vuln.publishedAt,
            updatedAt: vuln.updatedAt,
          },
          scope,
        );
        persistedAdvisories += 1;

        for (const affect of vuln.affects) {
          const pkgTarget = bomRefToPackageComponent.get(affect.targetBomRef);
          if (!pkgTarget) {
            continue;
          }
          const evalResult = evaluateCycloneDxPackageFinding({
            ecosystem: pkgTarget.ecosystem,
            installedVersion: pkgTarget.versionString,
            versions: affect.versions,
            analysisState: vuln.analysisState,
            recommendationText: vuln.recommendationText,
          });
          const finding = await upsertPackageFinding(
            {
              lotId: pkgTarget.lotId,
              advisoryId: advisory.id,
              applicabilityStatus: evalResult.applicabilityStatus,
              matchConfidence: evalResult.matchConfidence,
              evidenceSource: evalResult.evidenceSource,
              analysisState: vuln.analysisState,
              analysisJustification: vuln.analysisJustification,
              analysisDetail: vuln.analysisDetail,
              affectedRangeRaw: affect.affectedRangeRaw,
              fixedVersion: evalResult.fixedVersion,
              fixProvenance: evalResult.fixProvenance,
              recommendedUpgrade: evalResult.recommendedUpgrade,
              sourceSbomId: docState.doc.id,
              actorId: actor,
            },
            scope,
          );
          persistedFindings += 1;
          observationsToPersist.push({
            findingId: finding.id,
            sbomId: docState.doc.id,
            lotId: pkgTarget.lotId,
            advisoryId: advisory.id,
            applicabilityStatus: evalResult.applicabilityStatus,
            matchConfidence: evalResult.matchConfidence,
            analysisState: vuln.analysisState,
            affectedRangeRaw: affect.affectedRangeRaw,
            fixedVersion: evalResult.fixedVersion,
            fixProvenance: evalResult.fixProvenance,
          });
        }
      }

      if (observationsToPersist.length > 0) {
        await upsertFindingObservationsBatch(observationsToPersist, scope);
      }
    }

    let completedDoc;
    try {
      completedDoc = await updateSbomDocumentLifecycle(
        docState.doc.id,
        scope,
        'COMPLETED',
        committedComponents,
        committedEdges,
        null,
      );
    } catch (completeErr) {
      if (completeErr instanceof SbomAlreadyCompletedError) {
        return {
          status: 'SKIPPED_COMPLETED',
          sbomId: completeErr.completedDoc.id,
          projectKey: scope,
          lifecycleState: 'COMPLETED',
          componentCount: completeErr.completedDoc.componentCount,
          edgeCount: completeErr.completedDoc.edgeCount,
          createdLotIds: [],
          reusedLotIds: [],
        };
      }
      throw completeErr;
    }

    const vulnAuditSuffix =
      persistedAdvisories > 0 || persistedFindings > 0
        ? `, ${persistedAdvisories} advisories, ${persistedFindings} findings`
        : '';
    await recordAuditEvent(
      docState.doc.id,
      actor,
      'SBOM_CYCLONEDX_INGESTED',
      `Ingested CycloneDX ${parsed.specVersion} (${committedComponents} components, ${committedEdges} dependency edges${vulnAuditSuffix})`,
      scope,
    );

    return {
      status: docState.action === 'RETRY_RESUME' ? 'RETRY_COMPLETED' : 'INGESTED',
      sbomId: completedDoc.id,
      projectKey: scope,
      lifecycleState: 'COMPLETED',
      componentCount: committedComponents,
      edgeCount: committedEdges,
      advisoryCount: persistedAdvisories,
      findingCount: persistedFindings,
      createdLotIds,
      reusedLotIds,
    };
  } catch (err) {
    const failState: Extract<SbomLifecycleState, 'PARTIAL' | 'FAILED'> =
      committedComponents > 0 ||
      committedEdges > 0 ||
      createdLotIds.length > 0 ||
      persistedAdvisories > 0 ||
      persistedFindings > 0
        ? 'PARTIAL'
        : 'FAILED';
    const rawReason = (err instanceof Error ? err.message : 'CycloneDX ingestion failure').slice(0, 500) || 'CycloneDX ingestion failure';
    const persistedSummary =
      err instanceof ValidationError
        ? rawReason.split(/\r?\n/)[0].slice(0, 300)
        : `Storage persistence interrupted (${failState}: ${committedComponents} component(s), ${committedEdges} edge(s) committed).`;
    try {
      await updateSbomDocumentLifecycle(
        docState.doc.id,
        scope,
        failState,
        committedComponents,
        committedEdges,
        persistedSummary,
      );
    } catch {
      // Preserve original failure root cause.
    }
    console.warn('[RecallTwin] CycloneDX SBOM ingestion stopped cleanly', {
      projectKey: scope,
      sbomId: docState.doc.id,
      lifecycleState: failState,
      committedComponents,
      committedEdges,
      reason: rawReason,
    });
    throw new PartialSbomIngestionError(
      docState.doc.id,
      scope,
      failState,
      committedComponents,
      committedEdges,
      err,
    );
  }
}
