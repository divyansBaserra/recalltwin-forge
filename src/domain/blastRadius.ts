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

function collectDirectedEdges(id: string, hop: number, idx: NodeIndex): LotEdge[] {
  const out = idx.outgoing.get(id) ?? [];
  const inc = idx.incoming.get(id) ?? [];

  if (idx.suppliers.has(id)) {
    return hop === 0 ? out : [];
  }
  if (idx.lots.has(id)) {
    return [...out, ...inc.filter((e) => e.relation === 'SUPPLIES')];
  }
  if (idx.assemblies.has(id)) {
    return hop === 0 ? [...out, ...inc.filter((e) => e.relation === 'INSTALLED_IN')] : out;
  }
  if (idx.artifacts.has(id)) {
    return hop === 0
      ? [...out, ...inc.filter((e) => e.relation === 'TRACKED_IN_JIRA' || e.relation === 'GOVERNED_BY_SOP')]
      : [];
  }
  return [];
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
  if (std === 'FDA_21_CFR_820') {
    return 1.35;
  }
  if (std === 'AS9100') {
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
  const queue: Array<{ id: string; hop: number }> = [{ id: rootId, hop: 0 }];
  const graphNodes: GraphNodeView[] = [];
  const graphEdges: LotEdge[] = [];
  const seenEdgeKeys = new Set<string>();
  let truncated = input.edges.length > MAX_EDGES;

  for (let head = 0; head < queue.length && head < MAX_VISITED_NODES; head += 1) {
    const current = queue[head];
    const view = toNodeView(current.id, current.hop, idx);
    if (view) {
      graphNodes.push(view);
    }
    if (current.hop >= maxHops) {
      continue;
    }
    const neighbors = collectDirectedEdges(current.id, current.hop, idx);
    for (const edge of neighbors) {
      const nextId = edge.sourceId === current.id ? edge.targetId : edge.sourceId;
      if (!toNodeView(nextId, current.hop + 1, idx)) {
        continue;
      }
      if (!visited.has(nextId)) {
        if (visited.size >= MAX_VISITED_NODES) {
          truncated = true;
          break;
        }
        visited.add(nextId);
        queue.push({ id: nextId, hop: current.hop + 1 });
      }
      const edgeKey = `${edge.sourceId}->${edge.targetId}:${edge.relation}`;
      if (!seenEdgeKeys.has(edgeKey)) {
        if (graphEdges.length >= MAX_EDGES) {
          truncated = true;
          break;
        }
        seenEdgeKeys.add(edgeKey);
        graphEdges.push(edge);
      }
    }
  }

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
  const supplier = suppliers.find((s) => s.id === targetLot.supplierId);
  const backup = supplier?.backupSupplierId
    ? suppliers.find((s) => s.id === supplier.backupSupplierId)
    : undefined;

  const baselineExposureUsd = Math.max(1, baseline.estimatedRecallCostUsd + baseline.dailySlaExposureUsd * 7);
  const backupCapacity = backup?.maxWeeklyCapacityUnits ?? 500;
  const capacityCoveragePct = backup
    ? Math.min(100, Math.round((backupCapacity / Math.max(1, targetLot.unitCount)) * 100))
    : 0;
  const delayDays = clampPositiveInt(options.delayDays, 7, 30);
  const rawScope = options.containmentScopePct;
  const scopePct =
    typeof rawScope === 'number' && Number.isFinite(rawScope)
      ? Math.max(10, Math.min(100, Math.round(rawScope)))
      : 100;
  const scopeScale = scopePct / 100;

  let factor = Math.round((0.08 + (0.42 - 0.08) * scopeScale) * 100) / 100;
  let recommendedDisposition: NcrDisposition = 'HOLD_PENDING_MRB';
  let summary = `Immediate containment on ${targetLot.lotCode} (${scopePct}% batch scope) isolates downstream assemblies before field shipment.`;

  if (options.scenario === 'DELAYED_RECALL') {
    factor = Math.round((1 + (delayDays / 7) * 0.45) * 100) / 100;
    recommendedDisposition = 'SCRAP';
    summary = `Delaying containment ${delayDays} days on ${targetLot.lotCode} propagates defective units across field assemblies (+${Math.round((factor - 1) * 100)}% SLA & recall cost).`;
  } else if (options.scenario === 'REROUTE_BACKUP') {
    const capacityShortfall = Math.max(0, 100 - capacityCoveragePct) / 100;
    const baseRerouteFactor = backup ? 0.24 + capacityShortfall * 0.2 : 0.38;
    factor = Math.round((0.06 + (baseRerouteFactor - 0.06) * scopeScale) * 100) / 100;
    recommendedDisposition = 'RETURN_TO_VENDOR_SCAR';
    summary = backup
      ? `Issue SCAR on ${targetLot.lotCode} (${scopePct}% scope) and reroute supply to ${backup.name} (${backup.region}, ${capacityCoveragePct}% capacity coverage), reducing exposure by ${Math.round((1 - factor) * 100)}%.`
      : `Quarantine ${targetLot.lotCode} (${scopePct}% scope) with internal stock reallocation (no pre-qualified backup supplier on file).`;
  }

  const simulatedExposureUsd = Math.round(baselineExposureUsd * factor);
  const savingsUsd = baselineExposureUsd - simulatedExposureUsd;
  const exposureReductionPct = Math.round((savingsUsd / baselineExposureUsd) * 100);

  return {
    scenario: options.scenario,
    targetLotId: targetLot.id,
    baselineExposureUsd,
    simulatedExposureUsd,
    savingsUsd,
    exposureReductionPct,
    backupSupplierName: backup?.name,
    capacityCoveragePct,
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

export function matchLotMentionInText(text: string, lots: ComponentLot[]): ComponentLot | null {
  const upper = text.trim().toUpperCase();
  if (!upper) return null;
  for (const lot of lots.slice(0, MAX_VISITED_NODES)) {
    if (containsCodeToken(upper, lot.lotCode) || containsCodeToken(upper, lot.partNumber)) {
      return lot;
    }
  }
  return null;
}
