import {
  ActionPriority,
  Assembly,
  BlastRadiusInput,
  BlastRadiusResult,
  ComponentLot,
  FdaRecallClass,
  GraphNodeView,
  LinkedArtifact,
  LotEdge,
  NcrDisposition,
  RankedSme,
  RegulatedStandard,
  SimulationDelta,
  SimulationOptions,
  SmeCandidate,
  Supplier,
} from './types';
import { assertSafeId, clampPositiveInt, ValidationError } from './validation';

export const MAX_GRAPH_HOPS = 6;
export const MAX_VISITED_NODES = 500;
export const MAX_EDGES = 1000;
const MAX_SME_CANDIDATES = 100;

interface NodeIndex {
  suppliers: Map<string, Supplier>;
  lots: Map<string, ComponentLot>;
  assemblies: Map<string, Assembly>;
  artifacts: Map<string, LinkedArtifact>;
  outgoing: Map<string, LotEdge[]>;
  incoming: Map<string, LotEdge[]>;
}

function buildNodeIndex(input: BlastRadiusInput): NodeIndex {
  const suppliers = new Map(input.suppliers.map((s) => [s.id, s]));
  const lots = new Map(input.lots.map((l) => [l.id, l]));
  const assemblies = new Map(input.assemblies.map((a) => [a.id, a]));
  const artifacts = new Map(input.artifacts.map((a) => [a.id, a]));
  const outgoing = new Map<string, LotEdge[]>();
  const incoming = new Map<string, LotEdge[]>();

  const boundedEdges = input.edges.slice(0, MAX_EDGES);
  for (const edge of boundedEdges) {
    const outList = outgoing.get(edge.sourceId) ?? [];
    outList.push(edge);
    outgoing.set(edge.sourceId, outList);

    const inList = incoming.get(edge.targetId) ?? [];
    inList.push(edge);
    incoming.set(edge.targetId, inList);
  }
  return { suppliers, lots, assemblies, artifacts, outgoing, incoming };
}

type TraversalMode = 'BOTH' | 'UP' | 'DOWN_DEPS';

interface DirectedStep {
  edge: LotEdge;
  nextMode: TraversalMode;
}

function collectDirectedSteps(
  id: string,
  hop: number,
  idx: NodeIndex,
  walkMode: TraversalMode,
): DirectedStep[] {
  const out = idx.outgoing.get(id) ?? [];
  const inc = idx.incoming.get(id) ?? [];

  if (idx.suppliers.has(id)) {
    return hop === 0 ? out.map((edge) => ({ edge, nextMode: 'UP' })) : [];
  }
  if (idx.lots.has(id)) {
    if (walkMode === 'DOWN_DEPS') {
      return [
        ...inc
          .filter((e) => e.relation === 'INSTALLED_IN')
          .map((edge) => ({ edge, nextMode: 'DOWN_DEPS' as const })),
        ...inc
          .filter((e) => e.relation === 'SUPPLIES')
          .map((edge) => ({ edge, nextMode: 'UP' as const })),
      ];
    }
    const baseSteps: DirectedStep[] = [
      ...out.map((edge) => ({ edge, nextMode: 'UP' as const })),
      ...inc
        .filter((e) => e.relation === 'SUPPLIES')
        .map((edge) => ({ edge, nextMode: 'UP' as const })),
    ];
    if (hop === 0 || walkMode === 'BOTH') {
      baseSteps.push(
        ...inc
          .filter((e) => e.relation === 'INSTALLED_IN')
          .map((edge) => ({ edge, nextMode: 'DOWN_DEPS' as const })),
      );
    }
    return baseSteps;
  }
  if (idx.assemblies.has(id)) {
    if (walkMode === 'DOWN_DEPS') {
      return [];
    }
    if (hop === 0 || walkMode === 'BOTH') {
      return [
        ...out.map((edge) => ({ edge, nextMode: 'UP' as const })),
        ...inc
          .filter((e) => e.relation === 'INSTALLED_IN')
          .map((edge) => ({ edge, nextMode: 'DOWN_DEPS' as const })),
      ];
    }
    return out.map((edge) => ({ edge, nextMode: 'UP' as const }));
  }
  if (idx.artifacts.has(id)) {
    if (hop > 0) {
      return [];
    }
    return [
      ...out.map((edge) => ({ edge, nextMode: 'UP' as const })),
      ...inc
        .filter((e) => e.relation === 'TRACKED_IN_JIRA' || e.relation === 'GOVERNED_BY_SOP')
        .map((edge) => ({
          edge,
          nextMode: edge.relation === 'TRACKED_IN_JIRA' ? ('BOTH' as const) : ('UP' as const),
        })),
    ];
  }
  return [];
}

/**
 * Returns directed neighbor edges allowed from a node at the given hop and traversal mode.
 */
export function collectDirectedEdges(
  id: string,
  hop: number,
  idx: NodeIndex,
  walkMode: TraversalMode = hop === 0 ? 'BOTH' : 'UP',
): LotEdge[] {
  return collectDirectedSteps(id, hop, idx, walkMode).map((step) => step.edge);
}

function toNodeView(id: string, hop: number, idx: NodeIndex): GraphNodeView | null {
  const sup = idx.suppliers.get(id);
  if (sup) {
    return { id, label: sup.name, category: 'SUPPLIER', status: sup.tier, hop };
  }
  const lot = idx.lots.get(id);
  if (lot) {
    return { id, label: `${lot.lotCode} (${lot.partName})`, category: 'LOT', status: lot.status, hop };
  }
  const asm = idx.assemblies.get(id);
  if (asm) {
    return { id, label: asm.name, category: 'ASSEMBLY', status: asm.regulatedStandard, hop };
  }
  const art = idx.artifacts.get(id);
  if (art) {
    return { id, label: `${art.externalKey}: ${art.title}`, category: art.kind, status: art.status ?? 'OPEN', hop };
  }
  return null;
}

function standardMultiplier(std: RegulatedStandard): number {
  if (std === 'PCI_DSS_4_0' || std === 'FDA_21_CFR_820') {
    return 1.35;
  }
  if (std === 'ISO_27001' || std === 'AS9100') {
    return 1.3;
  }
  return 1.2;
}

function computeRiskScore(
  lots: ComponentLot[],
  assemblies: Assembly[],
  artifacts: LinkedArtifact[],
): number {
  let score = 0;
  for (const lot of lots) {
    if (lot.status === 'QUARANTINED') {
      score += 35;
    } else if (lot.status === 'AT_RISK') {
      score += 22;
    } else {
      score += 5;
    }
  }
  for (const asm of assemblies) {
    score += Math.round(12 * standardMultiplier(asm.regulatedStandard));
  }
  const goalCount = artifacts.filter((a) => a.kind === 'ATLASSIAN_GOAL').length;
  score += Math.min(20, goalCount * 10);
  return Math.max(0, Math.min(100, score));
}

function recommendContainment(score: number, lots: ComponentLot[]): string {
  const hasQuarantined = lots.some((l) => l.status === 'QUARANTINED');
  if (hasQuarantined || score >= 75) {
    return 'IMMEDIATE_QUARANTINE_AND_8D_CAPA';
  }
  if (score >= 45) {
    return 'ENGINEERING_HOLD_AND_SUPPLIER_AUDIT';
  }
  return 'MONITOR_WITH_CONFLUENCE_TRACE';
}

function classifyRegulatoryRisk(
  lots: ComponentLot[],
  assemblies: Assembly[],
  nodes: GraphNodeView[],
  suppliers: Supplier[],
): { actionPriority: ActionPriority; fdaRecallClass: FdaRecallClass; rippleIndex: number } {
  const hasQuarantined = lots.some((l) => l.status === 'QUARANTINED');
  const hasAtRisk = lots.some((l) => l.status === 'AT_RISK');
  const hasLifeCritical = assemblies.some(
    (a) => a.regulatedStandard === 'FDA_21_CFR_820' || a.regulatedStandard === 'AS9100',
  );
  const singleSourcePenalty = lots.some((l) => !suppliers.find((s) => s.id === l.supplierId)?.backupSupplierId)
    ? 1.25
    : 1.0;

  let propagatedWeight = 0;
  for (const node of nodes) {
    propagatedWeight += 1 / (1 + node.hop * 0.5);
  }
  const rippleIndex = Math.round(propagatedWeight * singleSourcePenalty * 10) / 10;

  // AIAG-VDA FMEA: Severity-first Action Priority prevents high-severity hazards from being masked
  if (hasQuarantined && hasLifeCritical) {
    return { actionPriority: 'HIGH', fdaRecallClass: 'CLASS_I', rippleIndex };
  }
  if (hasQuarantined || (hasAtRisk && assemblies.length > 0)) {
    return { actionPriority: hasAtRisk && hasLifeCritical ? 'HIGH' : 'MEDIUM', fdaRecallClass: 'CLASS_II', rippleIndex };
  }
  return { actionPriority: 'LOW', fdaRecallClass: 'CLASS_III', rippleIndex };
}

export function computeBlastRadius(input: BlastRadiusInput): BlastRadiusResult {
  const rootId = assertSafeId(input.rootId, 'rootId');
  const maxHops = clampPositiveInt(input.maxHops, 4, MAX_GRAPH_HOPS);
  const idx = buildNodeIndex(input);

  if (!toNodeView(rootId, 0, idx)) {
    throw new ValidationError(`Unknown root node: ${rootId}`);
  }

  const visited = new Set<string>([rootId]);
  const emittedNodes = new Set<string>();
  const expandedStates = new Set<string>([`${rootId}:BOTH`]);
  const queue: Array<{ id: string; hop: number; walkMode: TraversalMode }> = [
    { id: rootId, hop: 0, walkMode: 'BOTH' },
  ];
  const graphNodes: GraphNodeView[] = [];
  const graphEdges: LotEdge[] = [];
  const seenEdgeKeys = new Set<string>();
  const truncationReasons: string[] = [];
  const recordTruncation = (reason: string): void => {
    if (!truncationReasons.includes(reason)) {
      truncationReasons.push(reason);
    }
  };
  if (input.edges.length > MAX_EDGES) {
    recordTruncation(`edge input limit (${MAX_EDGES})`);
  }

  const maxQueueIterations = MAX_VISITED_NODES * 3;
  for (let head = 0; head < queue.length; head += 1) {
    if (head >= maxQueueIterations) {
      recordTruncation(`traversal expansion cap (${MAX_VISITED_NODES} nodes)`);
      break;
    }
    const current = queue[head];
    if (!emittedNodes.has(current.id)) {
      const view = toNodeView(current.id, current.hop, idx);
      if (view) {
        graphNodes.push(view);
        emittedNodes.add(current.id);
      }
    }
    const neighbors = collectDirectedSteps(current.id, current.hop, idx, current.walkMode);
    if (current.hop >= maxHops) {
      for (const step of neighbors) {
        const nextId = step.edge.sourceId === current.id ? step.edge.targetId : step.edge.sourceId;
        if (toNodeView(nextId, current.hop + 1, idx) && !visited.has(nextId)) {
          recordTruncation(`max traversal depth (${maxHops} hops)`);
          break;
        }
      }
      continue;
    }
    for (const step of neighbors) {
      const { edge, nextMode } = step;
      const nextId = edge.sourceId === current.id ? edge.targetId : edge.sourceId;
      if (!toNodeView(nextId, current.hop + 1, idx)) {
        continue;
      }
      if (!visited.has(nextId)) {
        if (visited.size >= MAX_VISITED_NODES) {
          recordTruncation(`max node limit (${MAX_VISITED_NODES})`);
          break;
        }
        visited.add(nextId);
      }
      const edgeKey = `${edge.sourceId}->${edge.targetId}:${edge.relation}`;
      if (!seenEdgeKeys.has(edgeKey)) {
        if (graphEdges.length >= MAX_EDGES) {
          recordTruncation(`max edge limit (${MAX_EDGES})`);
          break;
        }
        seenEdgeKeys.add(edgeKey);
        graphEdges.push(edge);
      }
      const stateKey = `${nextId}:${nextMode}`;
      if (!expandedStates.has(stateKey)) {
        expandedStates.add(stateKey);
        queue.push({ id: nextId, hop: current.hop + 1, walkMode: nextMode });
      }
    }
  }
  const truncated = truncationReasons.length > 0;
  const truncationReason = truncated ? truncationReasons.join('; ') : undefined;

  const affectedLots = Array.from(visited)
    .map((id) => idx.lots.get(id))
    .filter((x): x is ComponentLot => Boolean(x));
  const affectedAssemblies = Array.from(visited)
    .map((id) => idx.assemblies.get(id))
    .filter((x): x is Assembly => Boolean(x));
  const affectedArtifacts = Array.from(visited)
    .map((id) => idx.artifacts.get(id))
    .filter((x): x is LinkedArtifact => Boolean(x));

  const unitsAtRisk = affectedLots.reduce((acc, l) => acc + l.unitCount, 0);
  const lotValueUsd = affectedLots.reduce((acc, l) => acc + l.unitCount * l.unitCostUsd, 0);
  const dailySlaExposureUsd = affectedAssemblies.reduce((acc, a) => acc + a.slaPenaltyPerDayUsd, 0);
  const containmentRiskScore = computeRiskScore(affectedLots, affectedAssemblies, affectedArtifacts);
  const regulatory = classifyRegulatoryRisk(affectedLots, affectedAssemblies, graphNodes, input.suppliers);

  return {
    rootId,
    affectedLots,
    affectedAssemblies,
    affectedArtifacts,
    containmentRiskScore,
    actionPriority: regulatory.actionPriority,
    fdaRecallClass: regulatory.fdaRecallClass,
    rippleIndex: regulatory.rippleIndex,
    unitsAtRisk,
    dailySlaExposureUsd,
    estimatedRecallCostUsd: lotValueUsd + dailySlaExposureUsd * 3,
    recommendedAction: recommendContainment(containmentRiskScore, affectedLots),
    graphNodes,
    graphEdges,
    truncated,
    ...(truncationReason ? { truncationReason } : {}),
  };
}

export interface ScenarioCostsSnapshot {
  dayZeroUnmitigatedUsd: number;
  rerouteUsd: number;
  quarantineUsd: number;
  delayedUsd: number;
  componentScrapUsd: number;
  wipLineHoldUsd: number;
  fieldEscapeUsd: number;
  backup?: Supplier;
  capacityCoveragePct: number;
}

/**
 * Single deterministic economic model shared by both the 0-30 day cost curve
 * and point-in-time mitigation strategy table so numbers always reconcile 1-to-1.
 */
export function computeScenarioCostsAtDay(
  baseline: BlastRadiusResult,
  targetLot: ComponentLot,
  suppliers: Supplier[],
  day: number,
  containmentScopePct = 100,
): ScenarioCostsSnapshot {
  const supplier = suppliers.find((s) => s.id === targetLot.supplierId);
  const backup = supplier?.backupSupplierId
    ? suppliers.find((s) => s.id === supplier.backupSupplierId)
    : undefined;

  const backupCapacity = backup?.maxWeeklyCapacityUnits ?? 500;
  const capacityCoveragePct = backup
    ? Math.min(100, Math.round((backupCapacity / Math.max(1, targetLot.unitCount)) * 100))
    : 0;
  const shortfallFactor = Math.max(0, 100 - capacityCoveragePct) / 100;
  const rerouteBaseFactor = backup ? 0.24 + shortfallFactor * 0.2 : 0.38;

  const safeDay = Math.max(0, Math.min(30, Math.round(day)));
  const rawScope = containmentScopePct;
  const scopePct =
    typeof rawScope === 'number' && Number.isFinite(rawScope)
      ? Math.max(10, Math.min(100, Math.round(rawScope)))
      : 100;
  const scopeScale = scopePct / 100;
  const containedMultiplier = 0.15 + 0.85 * scopeScale;

  const lotValue = targetLot.unitCount * targetLot.unitCostUsd;
  const baselineCost = Math.max(1, baseline.estimatedRecallCostUsd);
  const dayZeroUnmitigatedUsd = Math.max(1, Math.round(baselineCost * 0.6 + lotValue * 0.4));

  const escapeRatio = safeDay === 0 ? 0 : 1 - Math.exp(-Math.pow(safeDay / 14, 1.35));
  const componentScrapUsd = Math.round(lotValue * scopeScale * (0.35 + 0.65 * escapeRatio));
  const wipLineHoldUsd = Math.round(baseline.dailySlaExposureUsd * Math.min(safeDay, 12) * 0.45);
  const fieldEscapeUsd = Math.round(baselineCost * 1.45 * escapeRatio);

  const delayedUsd = dayZeroUnmitigatedUsd + wipLineHoldUsd + fieldEscapeUsd;
  const quarantineUsd = Math.round(
    (baselineCost * 0.42 + baseline.dailySlaExposureUsd * Math.min(safeDay, 4) * 0.25) * containedMultiplier,
  );
  const rerouteUsd = Math.round(
    (baselineCost * rerouteBaseFactor + baseline.dailySlaExposureUsd * Math.min(safeDay, 2) * 0.15) *
      containedMultiplier,
  );

  return {
    dayZeroUnmitigatedUsd,
    rerouteUsd,
    quarantineUsd,
    delayedUsd,
    componentScrapUsd,
    wipLineHoldUsd,
    fieldEscapeUsd,
    backup,
    capacityCoveragePct,
  };
}

export function simulateMitigation(
  baseline: BlastRadiusResult,
  lots: ComponentLot[],
  suppliers: Supplier[],
  options: SimulationOptions,
): SimulationDelta {
  const targetLot = lots.find((l) => l.id === options.targetLotId);
  if (!targetLot) {
    throw new ValidationError(`Target lot not found: ${options.targetLotId}`);
  }

  const delayDays = clampPositiveInt(options.delayDays, 7, 30);
  const rawScope = options.containmentScopePct;
  const scopePct =
    typeof rawScope === 'number' && Number.isFinite(rawScope)
      ? Math.max(10, Math.min(100, Math.round(rawScope)))
      : 100;

  const costs = computeScenarioCostsAtDay(baseline, targetLot, suppliers, delayDays, scopePct);
  const baselineExposureUsd = costs.dayZeroUnmitigatedUsd;

  let simulatedExposureUsd = costs.quarantineUsd;
  let recommendedDisposition: NcrDisposition = 'HOLD_PENDING_MRB';
  let summary = `Immediate hold on ${targetLot.lotCode} (${scopePct}% batch scope) isolates impacted assemblies before shipment.`;

  if (options.scenario === 'DELAYED_RECALL') {
    simulatedExposureUsd = costs.delayedUsd;
    recommendedDisposition = 'SCRAP';
    const pctIncrease = Math.round(((simulatedExposureUsd - baselineExposureUsd) / baselineExposureUsd) * 100);
    summary = `Delaying action ${delayDays} days on ${targetLot.lotCode} compounds field exposure (+${pctIncrease}% cost vs. Day-0 baseline).`;
  } else if (options.scenario === 'REROUTE_BACKUP') {
    simulatedExposureUsd = costs.rerouteUsd;
    recommendedDisposition = 'RETURN_TO_VENDOR_SCAR';
    const pctSaved = Math.round(((baselineExposureUsd - simulatedExposureUsd) / baselineExposureUsd) * 100);
    summary = costs.backup
      ? `Switch supply from ${targetLot.lotCode} (${scopePct}% scope) to ${costs.backup.name} (${costs.backup.region}, ${costs.capacityCoveragePct}% capacity coverage), saving ${pctSaved}% vs. Day-0 baseline.`
      : `Quarantine ${targetLot.lotCode} (${scopePct}% scope) with internal stock reallocation (no qualified backup supplier on file).`;
  }

  const savingsUsd = baselineExposureUsd - simulatedExposureUsd;
  const exposureReductionPct = Math.round((savingsUsd / baselineExposureUsd) * 100);

  return {
    scenario: options.scenario,
    targetLotId: targetLot.id,
    baselineExposureUsd,
    simulatedExposureUsd,
    savingsUsd,
    exposureReductionPct,
    backupSupplierName: costs.backup?.name,
    capacityCoveragePct: costs.capacityCoveragePct,
    recommendedDisposition,
    summary,
  };
}

export function rankUnloadedSme(candidates: SmeCandidate[]): RankedSme[] {
  const bounded = candidates.slice(0, MAX_SME_CANDIDATES);
  const ranked = bounded.map((c) => {
    const loadPenalty = Math.min(60, Math.max(0, c.activeJiraCount) * 6);
    const domainBonus = Math.min(40, Math.max(0, c.domainMatchScore));
    const suitabilityScore = Math.max(0, Math.min(100, 60 - loadPenalty + domainBonus));
    const rationale = `${c.teamName} | ${c.activeJiraCount} active Jira items | domain fit ${c.domainMatchScore}/40`;
    return { ...c, suitabilityScore, rationale };
  });
  ranked.sort((a, b) => b.suitabilityScore - a.suitabilityScore);
  return ranked;
}

export function findSiblingExposedLots(
  targetLot: ComponentLot,
  allLots: ComponentLot[],
): Array<{ lot: ComponentLot; matchReason: 'SHARED_FIRMWARE' | 'SHARED_SUPPLIER' }> {
  const siblings: Array<{ lot: ComponentLot; matchReason: 'SHARED_FIRMWARE' | 'SHARED_SUPPLIER' }> = [];
  for (const candidate of allLots.slice(0, MAX_VISITED_NODES)) {
    if (candidate.id === targetLot.id) continue;
    const sameFirmware = Boolean(
      targetLot.firmwareVersion && candidate.firmwareVersion && candidate.firmwareVersion === targetLot.firmwareVersion,
    );
    const sameSupplier = candidate.supplierId === targetLot.supplierId;
    if (sameFirmware) {
      siblings.push({ lot: candidate, matchReason: 'SHARED_FIRMWARE' });
    } else if (sameSupplier) {
      siblings.push({ lot: candidate, matchReason: 'SHARED_SUPPLIER' });
    }
  }
  return siblings;
}

function containsCodeToken(haystackUpper: string, rawCode: string): boolean {
  const token = rawCode.trim().toUpperCase();
  if (!token) return false;
  let fromIndex = 0;
  while (fromIndex <= haystackUpper.length) {
    const idx = haystackUpper.indexOf(token, fromIndex);
    if (idx === -1) return false;
    const before = idx > 0 ? haystackUpper.charAt(idx - 1) : '';
    const after = idx + token.length < haystackUpper.length ? haystackUpper.charAt(idx + token.length) : '';
    const beforeOk = !/[A-Z0-9_-]/.test(before);
    const afterOk = !/[A-Z0-9_-]/.test(after);
    if (beforeOk && afterOk) return true;
    fromIndex = idx + token.length;
  }
  return false;
}

export function matchLotMentionInText<T extends Pick<ComponentLot, 'lotCode' | 'partNumber'>>(
  text: string,
  lots: T[],
): T | null {
  const upper = text.trim().toUpperCase();
  if (!upper) return null;
  for (const lot of lots.slice(0, MAX_VISITED_NODES)) {
    if (containsCodeToken(upper, lot.lotCode) || containsCodeToken(upper, lot.partNumber)) {
      return lot;
    }
  }
  return null;
}
