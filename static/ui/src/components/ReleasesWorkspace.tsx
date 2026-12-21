import React, { useEffect, useMemo, useRef, useState } from 'react';
import { invoke } from '@forge/bridge';
import {
  AdvisoryRecord,
  AuditEventRow,
  BlastRadiusInput,
  BlastRadiusResult,
  ComponentLot,
  EdgeEvidenceRecord,
  PackageFindingRecord,
  PackageIdentityRecord,
  PrecisionRecallTelemetry,
  SbomComponentMembershipRecord,
  SbomDocumentRecord,
  SimulationDelta,
  TwgContextSnapshot,
  VulnerabilityGatePolicy,
} from '../types';
import {
  buildActorNameMap,
  formatAuditAction,
  formatLotStatus,
  formatPackageDisplayName,
  formatPackageParts,
  formatStandard,
  formatVulnerabilitySeverity,
  resolveActorDisplay,
} from '../utils/editorialFormat';
import {
  MAX_BULK_HOLD_SELECTION,
  selectVisibleBulkBatch,
  toggleBoundedBulkSelection,
} from '../utils/issueGateDisplay';
import {
  formatLinkedJiraOverflow,
  getContextualHoldAction,
  getScopedLinkedJiraIssues,
  isStackedMasterDetailViewport,
  RELEASE_HEALTH_STATES,
  ReleaseHealthFilter,
  ReleaseSubView,
  resolveOwnerAssignmentState,
  resolveReleaseVerdict,
} from '../utils/navigationModel';
import { SeverityFilter } from '../utils/vulnFindingsView';
import { BlastGraphCanvas } from './BlastGraphCanvas';
import { SimulationPanel } from './SimulationPanel';
import { TechnicalDetailsDisclosure } from './TechnicalDetailsDisclosure';
import {
  ActorAvatarBadge,
  AlertCircleIcon,
  PackageEcosystemIcon,
  SearchIcon,
} from './UiIcons';
import { downloadSampleCycloneDxSbom } from './SbomImportModal';

interface ScannedIssue {
  key: string;
  summary: string;
  status: string;
  assigneeName: string;
  matchedLotCode?: string;
}

interface Props {
  dataset: BlastRadiusInput;
  selectedLotId: string;
  selectedNodeId: string;
  maxHops: number;
  subView: ReleaseSubView;
  projectKey?: string;
  packageIdentities: PackageIdentityRecord[];
  sbomDocuments: SbomDocumentRecord[];
  sbomComponents: SbomComponentMembershipRecord[];
  edgeEvidence: EdgeEvidenceRecord[];
  advisories: AdvisoryRecord[];
  packageFindings: PackageFindingRecord[];
  findingsTruncated?: boolean;
  vulnerabilityPolicy?: VulnerabilityGatePolicy;
  vulnerabilityPolicyCorrupt?: boolean;
  vulnerabilityPolicyError?: string;
  auditEvents: AuditEventRow[];
  twg: TwgContextSnapshot;
  blast: BlastRadiusResult | null;
  telemetry: PrecisionRecallTelemetry | null;
  delayDays: number;
  scopePct: number;
  simulation: SimulationDelta | null;
  simulationError?: string | null;
  comparisons: SimulationDelta[];
  busy: boolean;
  loading?: boolean;
  searchInputRef: React.RefObject<HTMLInputElement>;
  healthFilter: ReleaseHealthFilter;
  onChangeHealthFilter: (filter: ReleaseHealthFilter) => void;
  severityFilter: SeverityFilter;
  onChangeSeverityFilter: (severity: SeverityFilter) => void;
  commandPaletteOpen?: boolean;
  externalGraphTrigger?: number;
  externalSimulatorTrigger?: number;
  externalConfirmTaskTrigger?: number;
  onConsumeExternalTriggers?: () => void;
  onSelectLot: (lotId: string) => void;
  onSelectNode: (nodeId: string) => void;
  onChangeMaxHops: (hops: number) => void;
  onStatusChange: (status: 'QUARANTINED' | 'CLEARED', lotId: string, reason?: string) => Promise<void>;
  onBulkHold: (lotIds: string[]) => Promise<boolean>;
  onCascadeHold: (lotIds: string[]) => Promise<void>;
  onLinkIssue: (lotId: string, issueKey: string) => Promise<void>;
  onAssignSme: (accountId: string, displayName: string, rationale: string, issueKey: string) => Promise<void>;
  onSpawnTasks: (mode?: 'SINGLE_TASK' | 'THREE_STEP_PLAN') => Promise<void>;
  onPublishReport: () => Promise<void>;
  onSimulate: (scenario: 'QUARANTINE_NOW' | 'REROUTE_BACKUP' | 'DELAYED_RECALL') => void;
  onDelayDaysChange: (days: number) => void;
  onScopePctChange: (pct: number) => void;
  onExportReport: (format: 'md' | 'json') => void;
  onOpenSecurityInbox: (lotCode?: string) => void;
  onInspectFinding: (finding: PackageFindingRecord, lotCode?: string) => void;
  onOpenCommandPalette: () => void;
  onOpenActivityLog: (lotFilter?: string) => void;
  onOpenSbomImport: () => void;
  onOpenAddRelease: () => void;
  onOpenSafeUrl: (url?: string) => Promise<void>;
}

function formatShortMonthDay(iso?: string | null): string {
  if (!iso) return '';
  const parsed = new Date(iso);
  if (Number.isNaN(parsed.getTime())) return '';
  return parsed.toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
}

function formatStatusLozengeLabel(status: ComponentLot['status']): string {
  if (status === 'QUARANTINED') return 'On hold';
  if (status === 'AT_RISK') return 'Needs review';
  return 'Ready';
}

export const ReleasesWorkspace: React.FC<Props> = ({
  dataset,
  selectedLotId,
  selectedNodeId,
  maxHops,
  subView,
  projectKey,
  packageIdentities,
  sbomDocuments,
  sbomComponents,
  edgeEvidence,
  advisories,
  packageFindings,
  findingsTruncated = false,
  vulnerabilityPolicy,
  vulnerabilityPolicyCorrupt = false,
  vulnerabilityPolicyError,
  auditEvents,
  twg,
  blast,
  telemetry,
  delayDays,
  scopePct,
  simulation,
  simulationError = null,
  comparisons,
  busy,
  loading = false,
  searchInputRef,
  healthFilter,
  onChangeHealthFilter,
  severityFilter,
  onChangeSeverityFilter,
  commandPaletteOpen = false,
  externalGraphTrigger = 0,
  externalSimulatorTrigger = 0,
  externalConfirmTaskTrigger = 0,
  onConsumeExternalTriggers,
  onSelectLot,
  onSelectNode,
  onChangeMaxHops,
  onStatusChange,
  onBulkHold,
  onCascadeHold,
  onLinkIssue,
  onAssignSme,
  onSpawnTasks,
  onPublishReport,
  onSimulate,
  onDelayDaysChange,
  onScopePctChange,
  onExportReport,
  onOpenSecurityInbox,
  onInspectFinding,
  onOpenCommandPalette,
  onOpenActivityLog,
  onOpenSbomImport,
  onOpenAddRelease: _onOpenAddRelease,
  onOpenSafeUrl,
}) => {
  const statusFilter = healthFilter;
  const setStatusFilter = onChangeHealthFilter;
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [sortField, setSortField] = useState<'STATUS' | 'NAME' | 'SERVICES'>('STATUS');
  const [sortAsc, setSortAsc] = useState<boolean>(true);
  const [checkedIds, setCheckedIds] = useState<string[]>([]);
  const [bulkCapHit, setBulkCapHit] = useState<boolean>(false);
  const [confirmBulkHold, setConfirmBulkHold] = useState<boolean>(false);
  const [confirmHoldStatus, setConfirmHoldStatus] = useState<'QUARANTINED' | 'CLEARED' | null>(null);
  const [holdReasonDraft, setHoldReasonDraft] = useState<string>('');
  const [confirmRelatedHold, setConfirmRelatedHold] = useState<boolean>(false);
  const [confirmTasks, setConfirmTasks] = useState<boolean>(false);
  const [creatingTasks, setCreatingTasks] = useState<boolean>(false);
  const taskSpawnLockRef = useRef<boolean>(false);
  const [showGraphModal, setShowGraphModal] = useState<boolean>(false);
  const [showSimulator, setShowSimulator] = useState<boolean>(subView === 'SIMULATOR');
  const [showOwnerTools, setShowOwnerTools] = useState<boolean>(subView === 'OWNER');
  const [showMoreMenu, setShowMoreMenu] = useState<boolean>(false);
  const [showTechDetails, setShowTechDetails] = useState<boolean>(false);
  const [targetIssueKey, setTargetIssueKey] = useState<string>('');
  const [scanningIssues, setScanningIssues] = useState<boolean>(false);
  const [scannedIssues, setScannedIssues] = useState<ScannedIssue[] | null>(null);
  const [scanError, setScanError] = useState<string | null>(null);
  const overflowRef = useRef<HTMLDivElement | null>(null);
  const ownerSectionRef = useRef<HTMLDivElement | null>(null);
  const linkedIssuesRowRef = useRef<HTMLDivElement | null>(null);
  const focusOwnerOnOpenRef = useRef<boolean>(false);
  const focusLinkedIssuesRef = useRef<boolean>(false);
  const [revealLinkedTick, setRevealLinkedTick] = useState<number>(0);

  useEffect(() => {
    if (!focusLinkedIssuesRef.current) return;
    focusLinkedIssuesRef.current = false;
    const container = linkedIssuesRowRef.current;
    if (!container) return;
    const prefersReduced =
      typeof window !== 'undefined' &&
      typeof window.matchMedia === 'function' &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    container.scrollIntoView({ behavior: prefersReduced ? 'auto' : 'smooth', block: 'center' });
    container.querySelector<HTMLElement>('button, a')?.focus();
  }, [selectedLotId, revealLinkedTick]);

  useEffect(() => {
    if (!showOwnerTools || !focusOwnerOnOpenRef.current) return;
    focusOwnerOnOpenRef.current = false;
    const container = ownerSectionRef.current;
    if (!container) return;
    const prefersReduced =
      typeof window !== 'undefined' &&
      typeof window.matchMedia === 'function' &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    container.scrollIntoView({ behavior: prefersReduced ? 'auto' : 'smooth', block: 'nearest' });
    const target = container.querySelector<HTMLElement>('button, select, input');
    target?.focus();
  }, [showOwnerTools, selectedLotId]);

  useEffect(() => {
    if (subView === 'SIMULATOR') {
      setShowSimulator(true);
    } else if (subView === 'OWNER') {
      setShowOwnerTools(true);
    }
  }, [subView]);

  useEffect(() => {
    if (externalGraphTrigger > 0) {
      setShowGraphModal(true);
      onConsumeExternalTriggers?.();
    }
  }, [externalGraphTrigger, onConsumeExternalTriggers]);

  useEffect(() => {
    if (externalSimulatorTrigger > 0) {
      setShowSimulator(true);
      onConsumeExternalTriggers?.();
    }
  }, [externalSimulatorTrigger, onConsumeExternalTriggers]);

  useEffect(() => {
    if (externalConfirmTaskTrigger > 0) {
      setConfirmTasks(true);
      onConsumeExternalTriggers?.();
    }
  }, [externalConfirmTaskTrigger, onConsumeExternalTriggers]);

  useEffect(() => {
    setConfirmHoldStatus(null);
    setConfirmRelatedHold(false);
    setConfirmTasks(false);
    setShowMoreMenu(false);
    setShowTechDetails(false);
    setHoldReasonDraft('');
  }, [selectedLotId]);

  useEffect(() => {
    if (!showMoreMenu) return;
    const onDocClick = (e: MouseEvent) => {
      if (overflowRef.current && !overflowRef.current.contains(e.target as Node)) {
        setShowMoreMenu(false);
      }
    };
    const onEsc = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !commandPaletteOpen) {
        setShowMoreMenu(false);
      }
    };
    document.addEventListener('mousedown', onDocClick);
    window.addEventListener('keydown', onEsc);
    return () => {
      document.removeEventListener('mousedown', onDocClick);
      window.removeEventListener('keydown', onEsc);
    };
  }, [showMoreMenu, commandPaletteOpen]);

  useEffect(() => {
    if ((!showGraphModal && !showSimulator) || commandPaletteOpen) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setShowGraphModal(false);
        setShowSimulator(false);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [showGraphModal, showSimulator, commandPaletteOpen]);

  const identityByLotId = useMemo(
    () => new Map(packageIdentities.map((p) => [p.lotId, p])),
    [packageIdentities],
  );
  const supplierById = useMemo(
    () => new Map(dataset.suppliers.map((s) => [s.id, s])),
    [dataset.suppliers],
  );
  const sbomsById = useMemo(
    () => new Map(sbomDocuments.map((d) => [d.id, d])),
    [sbomDocuments],
  );
  const advisoryById = useMemo(
    () => new Map(advisories.map((a) => [a.id, a])),
    [advisories],
  );
  const actorMap = useMemo(
    () => buildActorNameMap({ rankedSmes: twg.rankedSmes, artifacts: dataset.artifacts }),
    [twg.rankedSmes, dataset.artifacts],
  );

  const findingsByLotId = useMemo(() => {
    const map = new Map<string, PackageFindingRecord[]>();
    for (const f of packageFindings) {
      const list = map.get(f.lotId) ?? [];
      list.push(f);
      map.set(f.lotId, list);
    }
    return map;
  }, [packageFindings]);

  const linkedJiraByLotId = useMemo(() => {
    const map = new Map<string, ReturnType<typeof getScopedLinkedJiraIssues>>();
    for (const lot of dataset.lots) {
      map.set(
        lot.id,
        getScopedLinkedJiraIssues({
          lotId: lot.id,
          lotCode: lot.lotCode,
          edges: dataset.edges,
          artifacts: dataset.artifacts,
          auditEvents,
        }),
      );
    }
    return map;
  }, [dataset.lots, dataset.edges, dataset.artifacts, auditEvents]);

  const statusCounts = useMemo(
    () => ({
      ALL: dataset.lots.length,
      QUARANTINED: dataset.lots.filter((l) => l.status === 'QUARANTINED').length,
      AT_RISK: dataset.lots.filter((l) => l.status === 'AT_RISK').length,
      CLEARED: dataset.lots.filter((l) => l.status === 'CLEARED').length,
    }),
    [dataset.lots],
  );

  const visibleLots = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    const filtered = dataset.lots.filter((lot) => {
      if (statusFilter !== 'ALL' && lot.status !== statusFilter) return false;
      if (severityFilter !== 'ALL') {
        const lotSevs = (findingsByLotId.get(lot.id) ?? []).map(
          (f) => advisoryById.get(f.advisoryId)?.primarySeverity ?? 'UNKNOWN',
        );
        if (!lotSevs.includes(severityFilter)) return false;
      }
      if (!q) return true;
      const sup = supplierById.get(lot.supplierId)?.name ?? '';
      const services = dataset.assemblies
        .filter((a) => a.lotIds.includes(lot.id))
        .map((a) => a.name)
        .join(' ');
      const pkg = identityByLotId.get(lot.id);
      const displayName = formatPackageDisplayName(lot, pkg);
      return `${displayName} ${lot.lotCode} ${lot.partNumber} ${lot.partName} ${lot.firmwareVersion ?? ''} ${sup} ${services} ${pkg?.canonicalPurl ?? ''}`
        .toLowerCase()
        .includes(q);
    });
    const rank: Record<ComponentLot['status'], number> = { QUARANTINED: 0, AT_RISK: 1, CLEARED: 2 };
    const dir = sortAsc ? 1 : -1;
    return [...filtered].sort((a, b) => {
      if (sortField === 'NAME') {
        const nameA = formatPackageDisplayName(a, identityByLotId.get(a.id));
        const nameB = formatPackageDisplayName(b, identityByLotId.get(b.id));
        const cmp = nameA.localeCompare(nameB);
        return (cmp !== 0 ? cmp : a.lotCode.localeCompare(b.lotCode)) * dir;
      }
      if (sortField === 'SERVICES') {
        const svcA = dataset.assemblies.filter((assem) => assem.lotIds.includes(a.id)).length;
        const svcB = dataset.assemblies.filter((assem) => assem.lotIds.includes(b.id)).length;
        const issA = (findingsByLotId.get(a.id) ?? []).filter(
          (f) => f.applicabilityStatus === 'AFFECTED' || f.applicabilityStatus === 'UNKNOWN',
        ).length;
        const issB = (findingsByLotId.get(b.id) ?? []).filter(
          (f) => f.applicabilityStatus === 'AFFECTED' || f.applicabilityStatus === 'UNKNOWN',
        ).length;
        const cmp = svcA - svcB || issA - issB;
        return (cmp !== 0 ? cmp : a.lotCode.localeCompare(b.lotCode)) * dir;
      }
      const cmp = rank[a.status] - rank[b.status];
      return (cmp !== 0 ? cmp : a.lotCode.localeCompare(b.lotCode)) * dir;
    });
  }, [dataset.lots, dataset.assemblies, supplierById, identityByLotId, findingsByLotId, advisoryById, searchQuery, statusFilter, severityFilter, sortField, sortAsc]);

  const toggleSort = (field: 'STATUS' | 'NAME' | 'SERVICES') => {
    if (sortField === field) {
      setSortAsc((prev) => !prev);
      return;
    }
    setSortField(field);
    setSortAsc(field !== 'SERVICES');
  };

  const currentLot = dataset.lots.find((l) => l.id === selectedLotId) ?? dataset.lots[0];

  useEffect(() => {
    if (statusFilter === 'ALL' || visibleLots.length === 0) return;
    if (!visibleLots.some((l) => l.id === selectedLotId)) {
      onSelectLot(visibleLots[0].id);
    }
  }, [statusFilter, visibleLots, selectedLotId, onSelectLot]);

  const currentIdentity = currentLot ? identityByLotId.get(currentLot.id) : undefined;
  const currentParts = formatPackageParts(currentLot, currentIdentity);
  const currentLotLabel = currentLot ? formatPackageDisplayName(currentLot, currentIdentity) : 'Release';
  const currentFindings = currentLot ? (findingsByLotId.get(currentLot.id) ?? []) : [];
  const currentAffectedCount = currentFindings.filter((f) => f.applicabilityStatus === 'AFFECTED').length;
  const currentUnknownCount = currentFindings.filter((f) => f.applicabilityStatus === 'UNKNOWN').length;
  const currentOpenCount = currentAffectedCount + currentUnknownCount;
  const currentLinkedIssues = currentLot ? (linkedJiraByLotId.get(currentLot.id) ?? []) : [];

  useEffect(() => {
    setTargetIssueKey((prev) =>
      currentLinkedIssues.some((i) => i.externalKey === prev)
        ? prev
        : (currentLinkedIssues[0]?.externalKey ?? ''),
    );
  }, [currentLot?.id, currentLinkedIssues]);

  const matchesBlockingPolicy = useMemo(() => {
    if (!vulnerabilityPolicy || vulnerabilityPolicy.mode !== 'ENFORCE_POLICY') return false;
    const sevs = new Set(vulnerabilityPolicy.blockOnAffectedSeverities);
    return currentFindings.some((f) => {
      if (f.applicabilityStatus === 'UNKNOWN' && vulnerabilityPolicy.blockOnUnknownApplicability) {
        return true;
      }
      if (f.applicabilityStatus === 'AFFECTED') {
        const sev = advisoryById.get(f.advisoryId)?.primarySeverity ?? 'UNKNOWN';
        return sevs.has(sev);
      }
      return false;
    });
  }, [vulnerabilityPolicy, currentFindings, advisoryById]);

  const verdict = resolveReleaseVerdict({
    status: currentLot?.status,
    openFindingsCount: currentOpenCount,
    affectedCount: currentAffectedCount,
    unknownCount: currentUnknownCount,
    truncated: blast?.truncated,
    truncationReason: blast?.truncationReason,
    policyMode: vulnerabilityPolicy?.mode ?? null,
    policyCorrupt: vulnerabilityPolicyCorrupt,
    matchesBlockingPolicy,
  });

  const holdAction = getContextualHoldAction(currentLot?.status);
  const holdButtonLabel = currentLot?.status === 'QUARANTINED' ? 'Remove hold' : 'Put on hold';
  const activeIssue = currentLinkedIssues.find((i) => i.externalKey === targetIssueKey) ?? currentLinkedIssues[0];
  const ownerAssignmentState = resolveOwnerAssignmentState({
    linkedIssueCount: currentLinkedIssues.length,
    rankedSmesCount: twg.rankedSmes.length,
  });
  const siblingExposed = telemetry?.siblingCorrelations ?? [];
  const unquarantinedSiblingIds = siblingExposed.filter((s) => s.status !== 'QUARANTINED').map((s) => s.lotId);

  const currentAuditEvents = useMemo(() => {
    if (!currentLot) return [];
    return auditEvents.filter(
      (evt) => evt.lot_id === currentLot.id || evt.lot_id === currentLot.lotCode,
    );
  }, [auditEvents, currentLot]);

  const relatedPackageNames = useMemo(() => {
    if (!currentLot) return [];
    const seen = new Set<string>([currentLot.id]);
    const names: string[] = [];
    for (const s of siblingExposed) {
      if (seen.has(s.lotId)) continue;
      seen.add(s.lotId);
      const lot = dataset.lots.find((l) => l.id === s.lotId);
      names.push(lot ? formatPackageDisplayName(lot, identityByLotId.get(lot.id)) : s.partName);
    }
    if (names.length === 0) {
      const currentSbomIds = new Set(
        sbomComponents.filter((c) => c.lotId === currentLot.id).map((c) => c.sbomId),
      );
      for (const comp of sbomComponents) {
        if (!currentSbomIds.has(comp.sbomId) || seen.has(comp.lotId)) continue;
        seen.add(comp.lotId);
        const lot = dataset.lots.find((l) => l.id === comp.lotId);
        if (lot) {
          names.push(formatPackageDisplayName(lot, identityByLotId.get(lot.id)));
        }
      }
    }
    return names;
  }, [currentLot, siblingExposed, dataset.lots, identityByLotId, sbomComponents]);

  const latestActivitySummary = useMemo(() => {
    const latest = currentAuditEvents[0];
    if (!latest) return 'No recent activity';
    const actionLabel =
      latest.action_type.includes('QUARANTIN') || latest.action_type === 'STATUS_QUARANTINED'
        ? 'Hold placed'
        : formatAuditAction(latest.action_type);
    const dateStr = formatShortMonthDay(latest.created_at);
    const actor = resolveActorDisplay(latest.actor_account_id, actorMap, latest.detail);
    return `${actionLabel}${dateStr ? ` on ${dateStr}` : ''} by ${actor.displayName}`;
  }, [currentAuditEvents, actorMap]);

  const displayGraphNodes = useMemo(() => {
    return (blast?.graphNodes ?? []).map((node) => {
      if (node.category !== 'LOT') return node;
      const matched = dataset.lots.find((l) => l.id === node.id);
      if (!matched) return node;
      return {
        ...node,
        label: formatPackageDisplayName(matched, identityByLotId.get(matched.id)),
      };
    });
  }, [blast?.graphNodes, dataset.lots, identityByLotId]);

  async function handleScanIssues() {
    setScanningIssues(true);
    setScanError(null);
    try {
      const res = (await invoke('scanProjectIssuesAction', { projectKey })) as { issues: ScannedIssue[] };
      setScannedIssues(res.issues ?? []);
    } catch (err) {
      setScanError(err instanceof Error ? err.message : 'Unable to scan project Jira issues.');
    } finally {
      setScanningIssues(false);
    }
  }

  function openLinkingWorkflow() {
    focusOwnerOnOpenRef.current = true;
    if (showOwnerTools && ownerSectionRef.current) {
      focusOwnerOnOpenRef.current = false;
      ownerSectionRef.current.scrollIntoView({ behavior: 'auto', block: 'nearest' });
      ownerSectionRef.current.querySelector<HTMLElement>('button, select, input')?.focus();
    } else {
      setShowOwnerTools(true);
    }
    if (projectKey && projectKey !== 'GLOBAL' && !scannedIssues && !scanningIssues) {
      void handleScanIssues();
    }
  }

  function handleRevealAllLinkedIssues(lotId: string) {
    onSelectLot(lotId);
    const isStacked =
      typeof window !== 'undefined' &&
      ((typeof window.matchMedia === 'function' && window.matchMedia('(max-width: 1080px)').matches) ||
        isStackedMasterDetailViewport(window.innerWidth));
    if (isStacked) {
      focusLinkedIssuesRef.current = true;
      setRevealLinkedTick((n) => n + 1);
    }
  }

  if (dataset.lots.length === 0) {
    if (loading) {
      return (
        <section className="rt-sheet" style={{ padding: 16 }} aria-label="Loading releases" aria-busy="true">
          <div className="rt-table-skeleton">
            {[0, 1, 2].map((row) => (
              <div key={row} className="rt-skeleton-table-row">
                <span className="rt-skeleton-bar" style={{ width: '28%' }} />
                <span className="rt-skeleton-bar" style={{ width: '14%' }} />
                <span className="rt-skeleton-bar" style={{ width: '20%' }} />
                <span className="rt-skeleton-bar" style={{ width: '18%' }} />
              </div>
            ))}
          </div>
        </section>
      );
    }

    return (
      <div className="rt-onboarding-center-wrap">
        <section className="rt-onboarding-center-card" aria-label="No releases tracked yet">
          <h2 style={{ margin: '0 0 10px', fontSize: 18, fontWeight: 600, color: 'var(--rt-ink)' }}>
            No releases tracked yet
          </h2>
          <ol className="rt-onboarding-steps">
            <li>1. Import a CycloneDX SBOM (1.4–1.6 JSON) to populate packages and advisories.</li>
            <li>2. Link a Jira release ticket to enforce holds and approvals.</li>
          </ol>
          <div className="rt-actions" style={{ gap: 14, marginTop: 18 }}>
            <button
              type="button"
              className="rt-btn rt-btn-primary"
              disabled={busy}
              onClick={onOpenSbomImport}
            >
              + Import SBOM
            </button>
            <button
              type="button"
              className="rt-link-btn"
              style={{ fontSize: 13 }}
              disabled={busy}
              onClick={() => downloadSampleCycloneDxSbom()}
            >
              Download sample SBOM
            </button>
          </div>
          <p style={{ margin: '10px 0 0', fontSize: 12, color: 'var(--rt-ink-muted)' }}>
            Sample file (sample-cyclonedx-1.5.json) is example test data, not real project inventory.
          </p>
        </section>
      </div>
    );
  }

  return (
    <div>
      {/* FILTER & SEARCH TOOLBAR */}
      <div className="rt-releases-toolbar">
        <div className="rt-status-filters" role="group" aria-label="Filter releases by health status">
          <button
            type="button"
            className={`rt-status-pill rt-status-pill-all ${statusFilter === 'ALL' ? 'rt-status-pill-active' : ''}`}
            aria-pressed={statusFilter === 'ALL'}
            onClick={() => setStatusFilter('ALL')}
          >
            All ({statusCounts.ALL})
          </button>

          {RELEASE_HEALTH_STATES.map((item) => {
            const count = statusCounts[item.filter];
            const isActive = statusFilter === item.filter;
            const variantClass =
              item.filter === 'QUARANTINED'
                ? 'rt-status-pill-blocked'
                : item.filter === 'AT_RISK'
                  ? 'rt-status-pill-review'
                  : 'rt-status-pill-cleared';
            const dotColor =
              item.filter === 'QUARANTINED'
                ? '#E2483D'
                : item.filter === 'AT_RISK'
                  ? '#E2B203'
                  : '#22A06B';
            return (
              <button
                key={item.filter}
                type="button"
                className={`rt-status-pill ${variantClass} ${isActive ? 'rt-status-pill-active' : ''}`}
                aria-pressed={isActive}
                title={item.shortHint}
                onClick={() => setStatusFilter(isActive ? 'ALL' : item.filter)}
              >
                <span className="rt-pill-dot" style={{ backgroundColor: dotColor }} aria-hidden="true" />
                <span>
                  {item.label} ({count})
                </span>
              </button>
            );
          })}

          {severityFilter !== 'ALL' && (
            <button
              type="button"
              className="rt-status-pill rt-status-pill-all rt-status-pill-active"
              onClick={() => onChangeSeverityFilter('ALL')}
              title="Clear active security severity filter"
            >
              Severity: {formatVulnerabilitySeverity(severityFilter)} ×
            </button>
          )}
        </div>

        <div className="rt-search-wrap">
          <span className="rt-search-icon" aria-hidden="true">
            <SearchIcon size={15} />
          </span>
          <input
            ref={searchInputRef}
            className="rt-search-input"
            placeholder="Filter packages or services..."
            aria-label="Filter packages or services"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
          />
          <button
            type="button"
            className="rt-kbd-btn"
            aria-label="Open command palette"
            aria-keyshortcuts="Control+k Meta+k"
            onClick={onOpenCommandPalette}
            title="Open command palette (Ctrl+K or Cmd+K)"
          >
            ctrl+k
          </button>
        </div>
      </div>

      {/* 60/40 MASTER-DETAIL SPLIT */}
      <div className="rt-master-detail">
        {/* LEFT TABLE CARD */}
        <section className="rt-sheet rt-releases-sheet" aria-label="Package releases list">
          {checkedIds.length > 0 && (
            <div className="rt-bulk-bar">
              <span>
                <strong>{checkedIds.length}</strong> of {MAX_BULK_HOLD_SELECTION} max selected
                {bulkCapHit && (
                  <span style={{ color: 'var(--rt-ink-subtle)', fontWeight: 400 }}>
                    {' '}— capped at {MAX_BULK_HOLD_SELECTION} releases per batch
                  </span>
                )}
              </span>
              <div className="rt-actions">
                {confirmBulkHold ? (
                  <>
                    <button
                      type="button"
                      className="rt-btn rt-btn-compact rt-btn-danger"
                      disabled={busy}
                      onClick={() => {
                        void onBulkHold(checkedIds).then((ok) => {
                          setConfirmBulkHold(false);
                          if (ok) {
                            setCheckedIds([]);
                            setBulkCapHit(false);
                          }
                        });
                      }}
                    >
                      Confirm hold ({checkedIds.length})
                    </button>
                    <button
                      type="button"
                      className="rt-btn rt-btn-compact"
                      disabled={busy}
                      onClick={() => setConfirmBulkHold(false)}
                    >
                      Cancel
                    </button>
                  </>
                ) : (
                  <>
                    <button
                      type="button"
                      className="rt-btn rt-btn-compact rt-btn-subtle-danger"
                      disabled={busy}
                      onClick={() => setConfirmBulkHold(true)}
                    >
                      Hold selected
                    </button>
                    <button
                      type="button"
                      className="rt-btn rt-btn-compact"
                      onClick={() => {
                        setCheckedIds([]);
                        setBulkCapHit(false);
                      }}
                    >
                      Clear
                    </button>
                  </>
                )}
              </div>
            </div>
          )}

          {visibleLots.length > 0 && (
            <div className="rt-mobile-table-bar">
              <label className="rt-mobile-select-all">
                <input
                  type="checkbox"
                  aria-label={`Select up to ${MAX_BULK_HOLD_SELECTION} visible releases (compact view)`}
                  checked={
                    visibleLots.length > 0 &&
                    visibleLots.slice(0, MAX_BULK_HOLD_SELECTION).every((l) => checkedIds.includes(l.id))
                  }
                  onChange={(e) => {
                    if (e.target.checked) {
                      const batch = selectVisibleBulkBatch(visibleLots.map((l) => l.id));
                      setCheckedIds(batch.selectedIds);
                      setBulkCapHit(batch.capped);
                    } else {
                      setCheckedIds([]);
                      setBulkCapHit(false);
                    }
                  }}
                />
                <span>Select all</span>
              </label>

              <div className="rt-mobile-sort-group">
                <select
                  className="rt-select rt-mobile-sort-select"
                  aria-label="Sort releases by"
                  value={sortField}
                  onChange={(e) => {
                    const next = e.target.value as 'STATUS' | 'NAME' | 'SERVICES';
                    setSortField(next);
                    setSortAsc(next !== 'SERVICES');
                  }}
                >
                  <option value="STATUS">Sort: Status</option>
                  <option value="NAME">Sort: Package</option>
                  <option value="SERVICES">Sort: Services</option>
                </select>
                <button
                  type="button"
                  className="rt-icon-square-btn rt-mobile-sort-dir"
                  aria-label={sortAsc ? 'Sort ascending' : 'Sort descending'}
                  title={sortAsc ? 'Ascending order (toggle)' : 'Descending order (toggle)'}
                  onClick={() => setSortAsc((prev) => !prev)}
                >
                  {sortAsc ? '↑' : '↓'}
                </button>
              </div>
            </div>
          )}

          {visibleLots.length === 0 ? (
            <div style={{ padding: 28, textAlign: 'center', color: 'var(--rt-ink-subtle)', fontSize: 13, display: 'grid', gap: 10, justifyItems: 'center' }}>
              <span>No releases match the current filter.</span>
              {(statusFilter !== 'ALL' || searchQuery.trim().length > 0 || severityFilter !== 'ALL') && (
                <button
                  type="button"
                  className="rt-btn rt-btn-compact"
                  onClick={() => {
                    setStatusFilter('ALL');
                    onChangeSeverityFilter('ALL');
                    setSearchQuery('');
                  }}
                >
                  Show all releases
                </button>
              )}
            </div>
          ) : (
            <div className="rt-table-scroll" tabIndex={0} role="region" aria-label="Tracked package releases">
              <table className="rt-table rt-releases-table">
                <thead>
                  <tr>
                    <th scope="col" className="rt-rel-col-check">
                      <input
                        type="checkbox"
                        aria-label={`Select up to ${MAX_BULK_HOLD_SELECTION} visible releases`}
                        checked={
                          visibleLots.length > 0 &&
                          visibleLots.slice(0, MAX_BULK_HOLD_SELECTION).every((l) => checkedIds.includes(l.id))
                        }
                        onChange={(e) => {
                          if (e.target.checked) {
                            const batch = selectVisibleBulkBatch(visibleLots.map((l) => l.id));
                            setCheckedIds(batch.selectedIds);
                            setBulkCapHit(batch.capped);
                          } else {
                            setCheckedIds([]);
                            setBulkCapHit(false);
                          }
                        }}
                      />
                    </th>
                    <th scope="col" aria-sort={sortField === 'NAME' ? (sortAsc ? 'ascending' : 'descending') : 'none'}>
                      <button type="button" className="rt-sort-btn" onClick={() => toggleSort('NAME')}>
                        Package {sortField === 'NAME' ? (sortAsc ? '↑' : '↓') : ''}
                      </button>
                    </th>
                    <th scope="col" aria-sort={sortField === 'STATUS' ? (sortAsc ? 'ascending' : 'descending') : 'none'}>
                      <button type="button" className="rt-sort-btn" onClick={() => toggleSort('STATUS')}>
                        Status {sortField === 'STATUS' ? (sortAsc ? '↑' : '↓') : ''}
                      </button>
                    </th>
                    <th scope="col" aria-sort={sortField === 'SERVICES' ? (sortAsc ? 'ascending' : 'descending') : 'none'}>
                      <button type="button" className="rt-sort-btn" onClick={() => toggleSort('SERVICES')}>
                        Services {sortField === 'SERVICES' ? (sortAsc ? '↑' : '↓') : ''}
                      </button>
                    </th>
                    <th scope="col">Linked Jira issue</th>
                    <th scope="col">Assigned</th>
                  </tr>
                </thead>
                <tbody>
                  {visibleLots.map((lot) => {
                    const idRec = identityByLotId.get(lot.id);
                    const parts = formatPackageParts(lot, idRec);
                    const servicesCount = dataset.assemblies.filter((a) => a.lotIds.includes(lot.id)).length;
                    const lotFindings = findingsByLotId.get(lot.id) ?? [];
                    const openCves = lotFindings.filter(
                      (f) => f.applicabilityStatus === 'AFFECTED' || f.applicabilityStatus === 'UNKNOWN',
                    ).length;
                    const linked = linkedJiraByLotId.get(lot.id) ?? [];
                    const linkedSummary = formatLinkedJiraOverflow(linked);
                    const primaryIssue = linkedSummary.primary;
                    const ownerDisplay = primaryIssue?.ownerName
                      ? resolveActorDisplay(primaryIssue.ownerName, actorMap)
                      : null;
                    const isSelected = currentLot?.id === lot.id;

                    return (
                      <tr
                        key={lot.id}
                        className={`rt-row-clickable ${isSelected ? 'rt-row-selected' : ''}`}
                        aria-selected={isSelected}
                        onClick={() => onSelectLot(lot.id)}
                      >
                        <td className="rt-rel-cell-check" onClick={(e) => e.stopPropagation()}>
                          <label className="rt-checkbox-hit">
                            <input
                              type="checkbox"
                              aria-label={`Select ${parts.baseName}`}
                              checked={checkedIds.includes(lot.id)}
                              disabled={!checkedIds.includes(lot.id) && checkedIds.length >= MAX_BULK_HOLD_SELECTION}
                              onChange={() => {
                                setBulkCapHit(false);
                                setCheckedIds((prev) => toggleBoundedBulkSelection(prev, lot.id));
                              }}
                            />
                          </label>
                        </td>
                        <td className="rt-rel-cell-pkg">
                          <div className="rt-pkg-cell-wrap">
                            <PackageEcosystemIcon ecosystem={parts.ecosystem} size={18} />
                            <button
                              type="button"
                              className="rt-link-btn rt-pkg-name-btn"
                              title={parts.version ? `${parts.baseName} (${parts.version})` : parts.baseName}
                              onClick={(e) => {
                                e.stopPropagation();
                                onSelectLot(lot.id);
                              }}
                            >
                              {parts.baseName}
                            </button>
                            {parts.version && <span className="rt-version-pill">{parts.version}</span>}
                          </div>
                        </td>
                        <td className="rt-rel-cell-status">
                          <span className={`rt-badge rt-badge-${lot.status}`}>
                            {formatStatusLozengeLabel(lot.status)}
                          </span>
                        </td>
                        <td className="rt-rel-cell-services" data-label="Services">
                          <span className="rt-services-summary">
                            <span>{servicesCount} {servicesCount === 1 ? 'service' : 'services'}</span>
                            <span aria-hidden="true"> • </span>
                            <span>{openCves} {openCves === 1 ? 'alert' : 'alerts'}</span>
                          </span>
                        </td>
                        <td className="rt-rel-cell-jira" data-label="Jira">
                          {primaryIssue ? (
                            <div className="rt-jira-cell-badges">
                              <button
                                type="button"
                                className="rt-badge rt-badge-INFO rt-badge-action"
                                aria-label={`Open Jira issue ${primaryIssue.externalKey}`}
                                onClick={(e) => {
                                  e.stopPropagation();
                                  void onOpenSafeUrl(`/browse/${primaryIssue.externalKey}`);
                                }}
                              >
                                {primaryIssue.externalKey}
                              </button>
                              {linkedSummary.extraCount > 0 && (
                                <button
                                  type="button"
                                  className="rt-badge rt-badge-NEUTRAL rt-badge-action"
                                  title={linkedSummary.allIssues.map((iss) => iss.externalKey).join(', ')}
                                  aria-label={`View all ${linkedSummary.allIssues.length} linked Jira issues for ${parts.baseName}`}
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    handleRevealAllLinkedIssues(lot.id);
                                  }}
                                >
                                  +{linkedSummary.extraCount}
                                </button>
                              )}
                            </div>
                          ) : (
                            <span style={{ color: 'var(--rt-ink-muted)' }}>—</span>
                          )}
                        </td>
                        <td className="rt-rel-cell-owner" data-label="Assigned">
                          <button
                            type="button"
                            className="rt-inline-owner-btn"
                            title={
                              ownerDisplay
                                ? `${ownerDisplay.displayName} — Manage owner and Jira link`
                                : 'Manage owner and Jira link'
                            }
                            onClick={(e) => {
                              e.stopPropagation();
                              onSelectLot(lot.id);
                              focusOwnerOnOpenRef.current = true;
                              setShowOwnerTools(true);
                            }}
                          >
                            {ownerDisplay ? (
                              <ActorAvatarBadge
                                displayName={ownerDisplay.displayName}
                                initials={ownerDisplay.initials}
                                isSystem={ownerDisplay.isSystem}
                              />
                            ) : (
                              <span style={{ fontSize: 13, color: 'var(--rt-ink-muted)' }}>Unassigned</span>
                            )}
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </section>

        {/* RIGHT INSPECTOR CARD */}
        {currentLot && (
          <aside className="rt-detail-pane rt-sheet" aria-label={`Release details for ${currentLotLabel}`}>
            <div className="rt-sheet-header">
              <div style={{ display: 'flex', alignItems: 'center', gap: 8, minWidth: 0, flexWrap: 'wrap' }}>
                <PackageEcosystemIcon ecosystem={currentParts.ecosystem} size={20} />
                <h2 style={{ margin: 0, fontSize: 16, fontWeight: 600, color: 'var(--rt-ink)' }}>
                  {currentParts.baseName}
                </h2>
                {currentParts.version && <span className="rt-version-pill">{currentParts.version}</span>}
              </div>

              <div className="rt-actions" style={{ gap: 6, flexShrink: 0 }}>
                {confirmHoldStatus !== holdAction.targetStatus && (
                  <button
                    type="button"
                    className="rt-btn rt-btn-compact"
                    disabled={busy}
                    onClick={() => setConfirmHoldStatus(holdAction.targetStatus)}
                  >
                    {holdButtonLabel}
                  </button>
                )}

                <div className="rt-overflow-wrap" ref={overflowRef}>
                  <button
                    type="button"
                    className="rt-icon-square-btn"
                    aria-label="More release actions"
                    aria-expanded={showMoreMenu}
                    onClick={() => setShowMoreMenu((prev) => !prev)}
                  >
                    <svg width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true">
                      <circle cx="3.5" cy="8" r="1.25" fill="currentColor" />
                      <circle cx="8" cy="8" r="1.25" fill="currentColor" />
                      <circle cx="12.5" cy="8" r="1.25" fill="currentColor" />
                    </svg>
                  </button>
                  {showMoreMenu && (
                    <div className="rt-overflow-menu" role="menu">
                      <button
                        type="button"
                        role="menuitem"
                        className="rt-overflow-item"
                        onClick={() => {
                          setShowOwnerTools((prev) => !prev);
                          setShowMoreMenu(false);
                        }}
                      >
                        {showOwnerTools ? 'Hide owner & Jira linking' : 'Manage owner & Jira link'}
                      </button>
                      <button
                        type="button"
                        role="menuitem"
                        className="rt-overflow-item"
                        onClick={() => {
                          setShowTechDetails((prev) => !prev);
                          setShowMoreMenu(false);
                        }}
                      >
                        {showTechDetails ? 'Hide technical details' : 'View technical details'}
                      </button>
                      {unquarantinedSiblingIds.length > 0 && (
                        <button
                          type="button"
                          role="menuitem"
                          className="rt-overflow-item"
                          onClick={() => {
                            setConfirmRelatedHold(true);
                            setShowMoreMenu(false);
                          }}
                        >
                          Hold related ({unquarantinedSiblingIds.length})
                        </button>
                      )}
                      <button
                        type="button"
                        role="menuitem"
                        className="rt-overflow-item"
                        disabled={!blast}
                        onClick={() => {
                          onExportReport('md');
                          setShowMoreMenu(false);
                        }}
                      >
                        Export report (.md)
                      </button>
                      <button
                        type="button"
                        role="menuitem"
                        className="rt-overflow-item"
                        disabled={!blast}
                        onClick={() => {
                          onExportReport('json');
                          setShowMoreMenu(false);
                        }}
                      >
                        Export report (JSON)
                      </button>
                      <button
                        type="button"
                        role="menuitem"
                        className="rt-overflow-item"
                        onClick={() => {
                          setShowMoreMenu(false);
                          window.print();
                        }}
                      >
                        Print release brief
                      </button>
                    </div>
                  )}
                </div>
              </div>
            </div>

            {confirmHoldStatus === holdAction.targetStatus && (
              <div style={{ padding: '0 20px 14px' }}>
                <div className="rt-confirm-box" role="region" aria-label="Confirm release status change" style={{ display: 'grid', gap: 8 }}>
                  <span>
                    {holdAction.targetStatus === 'QUARANTINED'
                      ? `Place ${currentLotLabel} on hold? Linked Jira release checks will block until lifted.`
                      : currentOpenCount > 0
                        ? `Lift manual hold on ${currentLotLabel} even though ${currentOpenCount} open security issue(s) remain?`
                        : `Lift hold and mark ${currentLotLabel} ready?`}
                  </span>
                  <input
                    className="rt-input"
                    placeholder="Reason for decision (optional)"
                    aria-label="Reason for status change"
                    maxLength={200}
                    value={holdReasonDraft}
                    onChange={(e) => setHoldReasonDraft(e.target.value)}
                  />
                  <div className="rt-actions">
                    <button
                      type="button"
                      className={`rt-btn rt-btn-compact ${holdAction.tone === 'danger' ? 'rt-btn-danger' : 'rt-btn-success'}`}
                      disabled={busy}
                      onClick={() => {
                        void onStatusChange(holdAction.targetStatus, currentLot.id, holdReasonDraft).then(() => {
                          setConfirmHoldStatus(null);
                          setHoldReasonDraft('');
                        });
                      }}
                    >
                      Confirm {holdAction.label}
                    </button>
                    <button
                      type="button"
                      className="rt-btn rt-btn-compact"
                      disabled={busy}
                      onClick={() => setConfirmHoldStatus(null)}
                    >
                      Cancel
                    </button>
                  </div>
                </div>
              </div>
            )}

            {/* STATUS ALERT BANNER (when held or blocked) */}
            {currentLot.status === 'QUARANTINED' ? (
              <div className="rt-hold-alert" role="status">
                <AlertCircleIcon size={16} />
                <div>
                  <strong>Manual hold active</strong> — Linked Jira release checks are blocked until this hold is lifted.
                </div>
              </div>
            ) : verdict.tone === 'BLOCKED' ? (
              <div className="rt-hold-alert" role="status">
                <AlertCircleIcon size={16} />
                <div>
                  <strong>{verdict.headline}</strong> — {verdict.blockerText}
                </div>
              </div>
            ) : null}

            {/* 4-COLUMN HORIZONTAL QUICK ACTIONS */}
            <div className="rt-quick-actions-grid" role="group" aria-label="Quick Actions">
              <button
                type="button"
                className="rt-quick-action-btn"
                disabled={busy || creatingTasks || !projectKey || projectKey === 'GLOBAL'}
                title={
                  projectKey && projectKey !== 'GLOBAL'
                    ? `Create 1 Jira task or 3-step remediation plan in Jira project ${projectKey}`
                    : 'Requires an active Jira project context'
                }
                onClick={() => setConfirmTasks(true)}
              >
                <span className="rt-quick-action-icon" aria-hidden="true">
                  <svg width="18" height="18" viewBox="0 0 18 18" fill="none">
                    <rect x="3.2" y="3.2" width="11.6" height="11.6" rx="2" stroke="currentColor" strokeWidth="1.5" />
                    <path d="M6.3 9.2L8.2 11L11.8 7.3" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
                  </svg>
                </span>
                <span className="rt-quick-action-copy">
                  {creatingTasks ? 'Creating tasks...' : 'Create Jira task'}
                </span>
              </button>

              <button
                type="button"
                className="rt-quick-action-btn"
                disabled={!blast}
                onClick={() => setShowGraphModal(true)}
              >
                <span className="rt-quick-action-icon" aria-hidden="true">
                  <svg width="18" height="18" viewBox="0 0 18 18" fill="none">
                    <circle cx="4.2" cy="9" r="2.1" stroke="currentColor" strokeWidth="1.5" />
                    <circle cx="13.8" cy="4.5" r="2.1" stroke="currentColor" strokeWidth="1.5" />
                    <circle cx="13.8" cy="13.5" r="2.1" stroke="currentColor" strokeWidth="1.5" />
                    <path d="M6.1 8.1L11.8 5.4M6.1 9.9L11.8 12.6" stroke="currentColor" strokeWidth="1.5" />
                  </svg>
                </span>
                <span className="rt-quick-action-copy">Dependencies</span>
              </button>

              <button
                type="button"
                className="rt-quick-action-btn"
                disabled={!blast}
                onClick={() => setShowSimulator(true)}
              >
                <span className="rt-quick-action-icon" aria-hidden="true">
                  <svg width="18" height="18" viewBox="0 0 18 18" fill="none">
                    <path d="M9 2.8V15.2" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" />
                    <path d="M6.2 6.2H3.8C3.2 6.2 2.8 6.6 2.8 7.2V10.8C2.8 11.4 3.2 11.8 3.8 11.8H6.2" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" />
                    <path d="M11.8 6.2H14.2C14.8 6.2 15.2 6.6 15.2 7.2V10.8C15.2 11.4 14.8 11.8 14.2 11.8H11.8" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" />
                  </svg>
                </span>
                <span className="rt-quick-action-copy">Fix options</span>
              </button>

              <button
                type="button"
                className="rt-quick-action-btn"
                disabled={busy}
                onClick={() => onOpenActivityLog(currentParts.baseName)}
              >
                <span className="rt-quick-action-icon" aria-hidden="true">
                  <svg width="18" height="18" viewBox="0 0 18 18" fill="none">
                    <path d="M5 2.8H10.8L13.8 5.8V14.2C13.8 14.8 13.3 15.2 12.8 15.2H5C4.4 15.2 4 14.8 4 14.2V3.8C4 3.2 4.4 2.8 5 2.8Z" stroke="currentColor" strokeWidth="1.5" strokeLinejoin="round" />
                    <circle cx="8.6" cy="10.2" r="2.1" stroke="currentColor" strokeWidth="1.4" />
                    <path d="M10.1 11.7L11.8 13.4" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" />
                  </svg>
                </span>
                <span className="rt-quick-action-copy">View audit log</span>
              </button>
            </div>

            {confirmTasks && projectKey && projectKey !== 'GLOBAL' && (
              <div style={{ padding: '0 20px 14px' }}>
                <div className="rt-confirm-box" role="region" aria-label="Confirm creating Jira tasks" style={{ display: 'grid', gap: 10 }}>
                  <div style={{ fontSize: 13 }}>
                    Choose what to create in <strong>{projectKey}</strong> for <strong>{currentLotLabel}</strong>:
                  </div>
                  <div style={{ display: 'grid', gap: 4, fontSize: 12, color: 'var(--rt-ink-subtle)' }}>
                    <div>
                      <strong>Create Jira task (1):</strong> Release gate check for {currentLotLabel}.
                    </div>
                    <div>
                      <strong>Create 3-step remediation plan (3):</strong> 1. Review/check hold · 2. Audit advisories · 3. Pick safe version.
                    </div>
                  </div>
                  <div className="rt-actions">
                    <button
                      type="button"
                      className="rt-btn rt-btn-compact rt-btn-primary"
                      disabled={busy || creatingTasks}
                      onClick={() => {
                        if (taskSpawnLockRef.current || busy || creatingTasks) return;
                        taskSpawnLockRef.current = true;
                        setConfirmTasks(false);
                        setCreatingTasks(true);
                        void onSpawnTasks('SINGLE_TASK').finally(() => {
                          taskSpawnLockRef.current = false;
                          setCreatingTasks(false);
                        });
                      }}
                    >
                      Create Jira task (1)
                    </button>
                    <button
                      type="button"
                      className="rt-btn rt-btn-compact"
                      disabled={busy || creatingTasks}
                      onClick={() => {
                        if (taskSpawnLockRef.current || busy || creatingTasks) return;
                        taskSpawnLockRef.current = true;
                        setConfirmTasks(false);
                        setCreatingTasks(true);
                        void onSpawnTasks('THREE_STEP_PLAN').finally(() => {
                          taskSpawnLockRef.current = false;
                          setCreatingTasks(false);
                        });
                      }}
                    >
                      Confirm &amp; create 3 tasks
                    </button>
                    <button
                      type="button"
                      className="rt-btn rt-btn-compact"
                      disabled={busy || creatingTasks}
                      onClick={() => setConfirmTasks(false)}
                    >
                      Cancel
                    </button>
                  </div>
                </div>
              </div>
            )}

            {confirmRelatedHold && unquarantinedSiblingIds.length > 0 && (
              <div style={{ padding: '0 20px 14px' }}>
                <div className="rt-confirm-box" role="region" aria-label="Confirm holding related releases">
                  <span>
                    Hold {unquarantinedSiblingIds.length} related release(s) sharing registry or services?
                  </span>
                  <div className="rt-actions">
                    <button
                      type="button"
                      className="rt-btn rt-btn-compact rt-btn-danger"
                      disabled={busy}
                      onClick={() => void onCascadeHold(unquarantinedSiblingIds).then(() => setConfirmRelatedHold(false))}
                    >
                      Confirm hold ({unquarantinedSiblingIds.length})
                    </button>
                    <button
                      type="button"
                      className="rt-btn rt-btn-compact"
                      disabled={busy}
                      onClick={() => setConfirmRelatedHold(false)}
                    >
                      Cancel
                    </button>
                  </div>
                </div>
              </div>
            )}

            {/* CLEAN KEY-VALUE METADATA LIST */}
            <div className="rt-meta-list">
              <div className="rt-meta-row">
                <span className="rt-meta-label">Affected service</span>
                <span className="rt-meta-value">
                  {blast && blast.affectedAssemblies.length > 0
                    ? blast.affectedAssemblies.map((a) => a.name).join(', ')
                    : 'No linked services'}
                </span>
              </div>

              <div className="rt-meta-row">
                <span className="rt-meta-label">Related dependency</span>
                <span className="rt-meta-value">
                  {relatedPackageNames.length > 0
                    ? relatedPackageNames.slice(0, 2).join(', ')
                    : 'No related dependencies'}
                </span>
              </div>

              <div className="rt-meta-row">
                <span className="rt-meta-label">Security findings</span>
                <span className="rt-meta-value">
                  {currentFindings.length === 0 ? (
                    'No issues found'
                  ) : (
                    <button
                      type="button"
                      className="rt-link-btn"
                      style={{ fontSize: 13 }}
                      onClick={() => onOpenSecurityInbox(currentParts.baseName)}
                    >
                      {currentFindings.length} {currentFindings.length === 1 ? 'issue' : 'issues'} ({currentOpenCount} open)
                    </button>
                  )}
                </span>
              </div>

              <div ref={linkedIssuesRowRef} className="rt-meta-row rt-meta-row-top">
                <span className="rt-meta-label">Linked Jira issues</span>
                <div className="rt-meta-value" style={{ display: 'flex', alignItems: 'center', flexWrap: 'wrap', gap: 6 }}>
                  {currentLinkedIssues.length === 0 ? (
                    <span style={{ color: 'var(--rt-ink-muted)', fontWeight: 400 }}>None linked</span>
                  ) : (
                    currentLinkedIssues.map((iss) => (
                      <button
                        key={iss.externalKey}
                        type="button"
                        className="rt-badge rt-badge-INFO rt-badge-action"
                        title={iss.title ? `${iss.externalKey}: ${iss.title}` : `Open ${iss.externalKey} in Jira`}
                        aria-label={`Open Jira issue ${iss.externalKey}`}
                        onClick={() => void onOpenSafeUrl(`/browse/${iss.externalKey}`)}
                      >
                        {iss.externalKey}
                      </button>
                    ))
                  )}
                  <button
                    type="button"
                    className="rt-link-btn"
                    style={{ fontSize: 12.5 }}
                    disabled={busy}
                    onClick={openLinkingWorkflow}
                  >
                    + Link Jira issue
                  </button>
                </div>
              </div>

              <div className="rt-meta-row">
                <span className="rt-meta-label">Owner</span>
                <span className="rt-meta-value">
                  {activeIssue?.ownerName ? (
                    (() => {
                      const owner = resolveActorDisplay(activeIssue.ownerName, actorMap);
                      return (
                        <span style={{ display: 'inline-flex', alignItems: 'center', flexWrap: 'wrap', gap: 10 }}>
                          <ActorAvatarBadge
                            displayName={owner.displayName}
                            initials={owner.initials}
                            isSystem={owner.isSystem}
                          />
                          <button
                            type="button"
                            className="rt-link-btn"
                            style={{ fontSize: 12.5 }}
                            onClick={() => setShowOwnerTools((prev) => !prev)}
                          >
                            {showOwnerTools ? 'Close' : 'Change'}
                          </button>
                        </span>
                      );
                    })()
                  ) : (
                    <span style={{ display: 'inline-flex', alignItems: 'center', gap: 10 }}>
                      <span style={{ color: 'var(--rt-ink-muted)', fontWeight: 400 }}>Unassigned</span>
                      <button
                        type="button"
                        className="rt-link-btn"
                        style={{ fontSize: 12.5 }}
                        onClick={() => setShowOwnerTools((prev) => !prev)}
                      >
                        {showOwnerTools ? 'Close' : 'Assign'}
                      </button>
                    </span>
                  )}
                </span>
              </div>

              <div className="rt-meta-row">
                <span className="rt-meta-label">Activity</span>
                <span className="rt-meta-value" style={{ fontWeight: 400 }}>
                  {latestActivitySummary}
                </span>
              </div>
            </div>

            {showOwnerTools && (
              <div ref={ownerSectionRef} className="rt-sheet-section" style={{ display: 'grid', gap: 12 }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
                  <span style={{ fontSize: 13, fontWeight: 600, color: 'var(--rt-ink)' }}>
                    Owner &amp; Jira linking
                  </span>
                  <button
                    type="button"
                    className="rt-link-btn"
                    style={{ fontSize: 12 }}
                    onClick={() => setShowOwnerTools(false)}
                  >
                    Hide
                  </button>
                </div>

                {currentLinkedIssues.length > 0 && activeIssue ? (
                  <div style={{ display: 'grid', gap: 8 }}>
                    {currentLinkedIssues.length > 1 && (
                      <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                        <select
                          className="rt-select"
                          aria-label="Target Jira Issue"
                          style={{ flex: '1 1 180px' }}
                          value={activeIssue.externalKey}
                          onChange={(e) => setTargetIssueKey(e.target.value)}
                        >
                          {currentLinkedIssues.map((iss) => (
                            <option key={iss.externalKey} value={iss.externalKey}>
                              {iss.externalKey} ({iss.ownerName ?? 'Unassigned'})
                            </option>
                          ))}
                        </select>
                        <button
                          type="button"
                          className="rt-btn rt-btn-compact"
                          onClick={() => void onOpenSafeUrl(`/browse/${activeIssue.externalKey}`)}
                        >
                          Open {activeIssue.externalKey}
                        </button>
                      </div>
                    )}

                    {ownerAssignmentState.canAssign ? (
                      <div style={{ display: 'grid', gap: 6 }}>
                        <div className="rt-prop-label">Assign lead on {activeIssue.externalKey}</div>
                        <div className="rt-actions" style={{ gap: 6 }}>
                          {twg.rankedSmes.slice(0, 3).map((sme) => (
                            <button
                              key={sme.accountId}
                              type="button"
                              className="rt-btn rt-btn-compact"
                              disabled={busy}
                              title={`${sme.teamName} — ${sme.rationale} (fit score ${sme.suitabilityScore}/100, ${sme.activeJiraCount} open)`}
                              onClick={() => void onAssignSme(sme.accountId, sme.displayName, sme.rationale, activeIssue.externalKey)}
                            >
                              Assign {sme.displayName}
                            </button>
                          ))}
                        </div>
                      </div>
                    ) : (
                      <div className="rt-inline-notice" role="status">
                        <span>{ownerAssignmentState.unavailableReason}</span>
                        <div className="rt-actions" style={{ gap: 6 }}>
                          <button
                            type="button"
                            className="rt-btn rt-btn-compact"
                            onClick={() => void onOpenSafeUrl(`/browse/${activeIssue.externalKey}`)}
                          >
                            Open {activeIssue.externalKey}
                          </button>
                        </div>
                      </div>
                    )}
                  </div>
                ) : (
                  <div className="rt-inline-notice" role="status">
                    <span>{ownerAssignmentState.unavailableReason}</span>
                    {projectKey && projectKey !== 'GLOBAL' && (
                      <div className="rt-actions" style={{ gap: 6 }}>
                        <button
                          type="button"
                          className="rt-btn rt-btn-compact"
                          disabled={scanningIssues || busy}
                          onClick={() => void handleScanIssues()}
                        >
                          {scanningIssues ? 'Searching Jira...' : `Find ${projectKey} issues to link`}
                        </button>
                        <button
                          type="button"
                          className="rt-btn rt-btn-compact"
                          disabled={busy || creatingTasks}
                          onClick={() => setConfirmTasks(true)}
                        >
                          Create Jira task
                        </button>
                      </div>
                    )}
                  </div>
                )}

                <div className="rt-actions" style={{ gap: 8 }}>
                  {projectKey && activeIssue && (
                    <button
                      type="button"
                      className="rt-btn rt-btn-compact"
                      disabled={scanningIssues || busy}
                      onClick={() => void handleScanIssues()}
                    >
                      {scanningIssues ? 'Searching Jira...' : `Find ${projectKey} issues to link`}
                    </button>
                  )}
                  <button
                    type="button"
                    className="rt-btn rt-btn-compact"
                    disabled={busy}
                    onClick={() => void onPublishReport()}
                  >
                    Publish Confluence summary
                  </button>
                </div>

                {scanError && <div className="rt-banner rt-banner-error" style={{ marginBottom: 0 }}>{scanError}</div>}

                {scannedIssues && (
                  <div style={{ display: 'grid', gap: 6 }}>
                    <div className="rt-prop-label">Connect existing {projectKey} issue to {currentLotLabel}</div>
                    {scannedIssues.length === 0 ? (
                      <span style={{ fontSize: 12, color: 'var(--rt-ink-muted)' }}>No Jira issues found.</span>
                    ) : (
                      scannedIssues.slice(0, 6).map((iss) => (
                        <div key={iss.key} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, fontSize: 12.5, padding: '6px 0', borderTop: '1px solid var(--rt-border)' }}>
                          <div style={{ minWidth: 0 }}>
                            <span className="rt-badge rt-badge-INFO">{iss.key}</span>{' '}
                            <span style={{ color: 'var(--rt-ink)' }}>{iss.summary}</span>
                          </div>
                          <button
                            type="button"
                            className="rt-btn rt-btn-compact"
                            disabled={busy}
                            onClick={() => void onLinkIssue(currentLot.id, iss.key)}
                          >
                            Link
                          </button>
                        </div>
                      ))
                    )}
                  </div>
                )}
              </div>
            )}

            {showTechDetails && (
              <div className="rt-sheet-section">
                <TechnicalDetailsDisclosure
                  lotCode={currentLot.lotCode}
                  identity={currentIdentity}
                  sbomRefs={sbomComponents.filter((c) => c.lotId === currentLot.id)}
                  sbomsById={sbomsById}
                  observedLinkCount={edgeEvidence.filter((ev) => ev.sourceId === currentLot.id || ev.targetId === currentLot.id).length}
                />
              </div>
            )}
          </aside>
        )}
      </div>

      {/* FULL-WIDTH DEPENDENCY GRAPH MODAL */}
      {showGraphModal && currentLot && blast && (
        <div
          className="rt-modal-backdrop"
          role="dialog"
          aria-modal="true"
          aria-label={`Dependency graph for ${currentLotLabel}`}
          onClick={(e) => {
            if (e.target === e.currentTarget) setShowGraphModal(false);
          }}
        >
          <div className="rt-modal rt-modal-wide" style={{ display: 'grid', gap: 14 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 12 }}>
              <div>
                <h2 style={{ margin: 0, fontSize: 17, fontWeight: 600, color: 'var(--rt-ink)' }}>
                  Dependencies — {currentLotLabel}
                </h2>
                <p className="rt-subtitle" style={{ margin: '2px 0 0' }}>
                  {blast.affectedLots.length} release(s) · {blast.affectedAssemblies.length} service(s) · {blast.affectedArtifacts.length} Jira &amp; doc records
                </p>
              </div>
              <div className="rt-actions">
                <select
                  className="rt-select"
                  style={{ height: 32 }}
                  aria-label="Traceability traversal depth"
                  value={maxHops}
                  onChange={(e) => onChangeMaxHops(Number(e.target.value))}
                >
                  {[1, 2, 3, 4, 5, 6].map((h) => (
                    <option key={h} value={h}>Depth: {h} {h === 1 ? 'level' : 'levels'}</option>
                  ))}
                </select>
                <button type="button" className="rt-btn rt-btn-compact" onClick={() => onExportReport('md')}>
                  Export .md
                </button>
                <button type="button" className="rt-btn rt-btn-compact" onClick={() => onExportReport('json')}>
                  Export JSON
                </button>
                <button type="button" className="rt-btn rt-btn-compact" onClick={() => window.print()}>
                  Print brief
                </button>
                <button type="button" className="rt-btn rt-btn-compact rt-btn-primary" onClick={() => setShowGraphModal(false)}>
                  Close
                </button>
              </div>
            </div>

            <BlastGraphCanvas
              nodes={displayGraphNodes}
              edges={blast.graphEdges}
              selectedNodeId={selectedNodeId}
              truncated={blast.truncated}
              truncationReason={blast.truncationReason}
              onSelectNode={(id) => {
                onSelectNode(id);
                if (dataset.lots.some((l) => l.id === id) && id !== currentLot.id) {
                  onSelectLot(id);
                }
              }}
              onPivotLot={(lotId) => {
                onSelectLot(lotId);
                onSelectNode(lotId);
              }}
              onOpenNode={(nodeId) => {
                const target = dataset.artifacts.find((a) => a.id === nodeId);
                if (target) void onOpenSafeUrl(target.url);
              }}
            />

            {(() => {
              const inspectedNode =
                displayGraphNodes.find((n) => n.id === selectedNodeId) ?? displayGraphNodes[0];
              if (!inspectedNode) return null;
              const matchedArt = dataset.artifacts.find((a) => a.id === inspectedNode.id);
              const matchedLot = dataset.lots.find((l) => l.id === inspectedNode.id);
              const nodeFindingsCount = matchedLot ? (findingsByLotId.get(matchedLot.id)?.length ?? 0) : 0;
              return (
                <div className="rt-graph-inspector">
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap', fontSize: 12.5 }}>
                    <span className="rt-mono-chip">Selected node</span>
                    <strong style={{ color: 'var(--rt-ink)' }}>{inspectedNode.label}</strong>
                    <span style={{ color: 'var(--rt-ink-subtle)' }}>
                      {inspectedNode.category === 'LOT'
                        ? `${formatLotStatus(matchedLot?.status ?? 'AT_RISK')} · ${nodeFindingsCount} security ${nodeFindingsCount === 1 ? 'finding' : 'findings'}`
                        : inspectedNode.category === 'ASSEMBLY'
                          ? formatStandard(inspectedNode.status)
                          : inspectedNode.category === 'SUPPLIER'
                            ? inspectedNode.status === 'TIER_1'
                              ? 'Tier 1 registry'
                              : inspectedNode.status === 'TIER_2'
                                ? 'Tier 2 registry'
                                : inspectedNode.status
                            : inspectedNode.status}
                    </span>
                  </div>
                  <div className="rt-actions" style={{ gap: 8 }}>
                    {matchedLot && (
                      <button
                        type="button"
                        className="rt-btn rt-btn-compact"
                        onClick={() => {
                          onOpenSecurityInbox(matchedLot.lotCode);
                          setShowGraphModal(false);
                        }}
                      >
                        Security findings ({nodeFindingsCount})
                      </button>
                    )}
                    {matchedArt && (
                      <button
                        type="button"
                        className="rt-btn rt-btn-compact"
                        onClick={() => void onOpenSafeUrl(matchedArt.url)}
                      >
                        Open {matchedArt.externalKey}
                      </button>
                    )}
                  </div>
                </div>
              );
            })()}
          </div>
        </div>
      )}

      {/* FULL-WIDTH RESPONSE SIMULATOR MODAL */}
      {showSimulator && currentLot && (
        <div
          className="rt-modal-backdrop"
          role="dialog"
          aria-modal="true"
          aria-label={`Response simulator for ${currentLotLabel}`}
          onClick={(e) => {
            if (e.target === e.currentTarget) setShowSimulator(false);
          }}
        >
          <div className="rt-modal rt-modal-wide" style={{ display: 'grid', gap: 14 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 12 }}>
              <div>
                <h2 style={{ margin: 0, fontSize: 17, fontWeight: 600, color: 'var(--rt-ink)' }}>
                  Release gate simulator &amp; fix options — {currentLotLabel}
                </h2>
              </div>
              <button
                type="button"
                className="rt-btn rt-btn-compact rt-btn-primary"
                onClick={() => setShowSimulator(false)}
              >
                Close
              </button>
            </div>
            <SimulationPanel
              targetLotId={currentLot.id}
              targetLot={currentLot}
              targetLotCode={currentLot.lotCode}
              targetLotLabel={currentLotLabel}
              blast={blast}
              packageIdentities={packageIdentities}
              advisories={advisories}
              packageFindings={packageFindings}
              findingsTruncated={findingsTruncated}
              vulnerabilityPolicy={vulnerabilityPolicy}
              vulnerabilityPolicyCorrupt={vulnerabilityPolicyCorrupt}
              vulnerabilityPolicyError={vulnerabilityPolicyError}
              linkedIssueKeys={currentLinkedIssues.map((i) => i.externalKey)}
              delayDays={delayDays}
              onDelayDaysChange={onDelayDaysChange}
              scopePct={scopePct}
              onScopePctChange={onScopePctChange}
              simulation={simulation}
              simulationError={simulationError}
              comparisons={comparisons}
              telemetry={telemetry}
              busy={busy}
              onSimulate={onSimulate}
              onInspectFinding={(finding, lotCode) => {
                setShowSimulator(false);
                onInspectFinding(finding, lotCode);
              }}
              onOpenPolicySettings={() => {
                setShowSimulator(false);
                onOpenSecurityInbox();
              }}
              onInspectRelease={() => setShowSimulator(false)}
            />
          </div>
        </div>
      )}
    </div>
  );
};
