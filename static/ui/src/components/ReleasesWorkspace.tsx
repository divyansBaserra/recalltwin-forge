import React, { useEffect, useMemo, useState } from 'react';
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
  formatAuditAction,
  formatCorrelationMatchText,
  formatFriendlyTimestamp,
  formatLotStatus,
  formatPackageDisplayName,
  formatPackageRegistryLabel,
  formatSourceVerification,
  formatStandard,
  formatVulnerabilitySeverity,
  describeApplicabilityPlain,
} from '../utils/editorialFormat';
import {
  MAX_BULK_HOLD_SELECTION,
  selectVisibleBulkBatch,
  toggleBoundedBulkSelection,
} from '../utils/issueGateDisplay';
import {
  formatTrackedDeployments,
  getContextualHoldAction,
  getScopedLinkedJiraIssues,
  RELEASE_HEALTH_STATES,
  ReleaseHealthFilter,
  ReleaseSubView,
  resolveReleaseVerdict,
} from '../utils/navigationModel';
import { SeverityFilter } from '../utils/vulnFindingsView';
import { BlastGraphCanvas } from './BlastGraphCanvas';
import { SecurityOverviewBar } from './SecurityOverviewBar';
import { SimulationPanel } from './SimulationPanel';
import { TechnicalDetailsDisclosure } from './TechnicalDetailsDisclosure';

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
  vulnerabilityPolicy?: VulnerabilityGatePolicy;
  vulnerabilityPolicyCorrupt?: boolean;
  auditEvents: AuditEventRow[];
  twg: TwgContextSnapshot;
  blast: BlastRadiusResult | null;
  telemetry: PrecisionRecallTelemetry | null;
  delayDays: number;
  scopePct: number;
  simulation: SimulationDelta | null;
  comparisons: SimulationDelta[];
  busy: boolean;
  searchInputRef: React.RefObject<HTMLInputElement>;
  healthFilter: ReleaseHealthFilter;
  onChangeHealthFilter: (filter: ReleaseHealthFilter) => void;
  severityFilter: SeverityFilter;
  onChangeSeverityFilter: (severity: SeverityFilter) => void;
  externalGraphTrigger?: number;
  externalSimulatorTrigger?: number;
  onSelectLot: (lotId: string) => void;
  onSelectNode: (nodeId: string) => void;
  onChangeMaxHops: (hops: number) => void;
  onStatusChange: (status: 'QUARANTINED' | 'CLEARED', lotId: string, reason?: string) => Promise<void>;
  onBulkHold: (lotIds: string[]) => Promise<boolean>;
  onCascadeHold: (lotIds: string[]) => Promise<void>;
  onLinkIssue: (lotId: string, issueKey: string) => Promise<void>;
  onAssignSme: (accountId: string, displayName: string, rationale: string, issueKey: string) => Promise<void>;
  onSpawnTasks: () => Promise<void>;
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

const STATUS_DOT: Record<ComponentLot['status'], string> = {
  QUARANTINED: 'var(--rt-danger)',
  AT_RISK: 'var(--rt-warning)',
  CLEARED: 'var(--rt-positive)',
};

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
  vulnerabilityPolicy,
  vulnerabilityPolicyCorrupt = false,
  auditEvents,
  twg,
  blast,
  telemetry,
  delayDays,
  scopePct,
  simulation,
  comparisons,
  busy,
  searchInputRef,
  healthFilter,
  onChangeHealthFilter,
  severityFilter,
  onChangeSeverityFilter,
  externalGraphTrigger = 0,
  externalSimulatorTrigger = 0,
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
  onOpenAddRelease,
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
  const [showGraphModal, setShowGraphModal] = useState<boolean>(false);
  const [showSimulator, setShowSimulator] = useState<boolean>(subView === 'SIMULATOR');
  const [showOwnerTools, setShowOwnerTools] = useState<boolean>(subView === 'OWNER');
  const [showReleaseActivity, setShowReleaseActivity] = useState<boolean>(false);
  const [targetIssueKey, setTargetIssueKey] = useState<string>('');
  const [scanningIssues, setScanningIssues] = useState<boolean>(false);
  const [scannedIssues, setScannedIssues] = useState<ScannedIssue[] | null>(null);
  const [scanError, setScanError] = useState<string | null>(null);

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
    }
  }, [externalGraphTrigger]);

  useEffect(() => {
    if (externalSimulatorTrigger > 0) {
      setShowSimulator(true);
    }
  }, [externalSimulatorTrigger]);

  useEffect(() => {
    setConfirmHoldStatus(null);
    setConfirmRelatedHold(false);
    setConfirmTasks(false);
    setHoldReasonDraft('');
  }, [selectedLotId]);

  useEffect(() => {
    if (!showGraphModal && !showSimulator) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setShowGraphModal(false);
        setShowSimulator(false);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [showGraphModal, showSimulator]);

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
  }, [dataset.lots, dataset.assemblies, supplierById, identityByLotId, findingsByLotId, searchQuery, statusFilter, sortField, sortAsc]);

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
  const currentSupplier = currentLot ? supplierById.get(currentLot.supplierId) : undefined;
  const currentLotLabel = currentLot ? formatPackageDisplayName(currentLot, currentIdentity) : 'Release';
  const currentSourceVer = formatSourceVerification(currentIdentity);
  const currentRegistry = formatPackageRegistryLabel(currentIdentity, currentSupplier);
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
  const activeIssue = currentLinkedIssues.find((i) => i.externalKey === targetIssueKey) ?? currentLinkedIssues[0];
  const siblingExposed = telemetry?.siblingCorrelations ?? [];
  const unquarantinedSiblingIds = siblingExposed.filter((s) => s.status !== 'QUARANTINED').map((s) => s.lotId);

  const currentAuditEvents = useMemo(() => {
    if (!currentLot) return [];
    return auditEvents.filter(
      (evt) => evt.lot_id === currentLot.id || evt.lot_id === currentLot.lotCode,
    );
  }, [auditEvents, currentLot]);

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

  return (
    <div style={{ display: 'grid', gap: 16 }}>
      <div className="rt-page-header" style={{ marginBottom: 0 }}>
        <div>
          <h1 className="rt-title">Releases</h1>
          <p className="rt-subtitle">
            Filter by release health or severity, inspect impact, and run contextual governance actions.
          </p>
        </div>
        <div className="rt-actions">
          <button type="button" className="rt-btn" disabled={busy} onClick={onOpenAddRelease}>
            + Add release
          </button>
          <button type="button" className="rt-btn rt-btn-primary" disabled={busy} onClick={onOpenSbomImport}>
            Import SBOM
          </button>
        </div>
      </div>

      {/* INTEGRATED OPERATIONAL STRIP: A. Release Health + B. Security Overview */}
      <div className="rt-ops-strip">
        <section className="rt-ops-panel" aria-label="Release Health">
          <div className="rt-ops-panel-head">
            <div>
              <h2 className="rt-ops-heading">Release Health</h2>
              <p className="rt-ops-sub">
                {statusCounts.ALL} tracked {statusCounts.ALL === 1 ? 'release' : 'releases'} in project scope
              </p>
            </div>
            {statusFilter !== 'ALL' && (
              <button
                type="button"
                className="rt-link-btn"
                style={{ fontSize: 12 }}
                onClick={() => setStatusFilter('ALL')}
              >
                Show all ({statusCounts.ALL})
              </button>
            )}
          </div>

          <div className="rt-health-grid" role="group" aria-label="Filter releases by health state">
            {RELEASE_HEALTH_STATES.map((item) => {
              const count = statusCounts[item.filter];
              const pct = statusCounts.ALL > 0 ? Math.round((count / statusCounts.ALL) * 100) : 0;
              const isActive = statusFilter === item.filter;
              const toneClass =
                item.filter === 'QUARANTINED'
                  ? 'rt-health-blocked'
                  : item.filter === 'AT_RISK'
                    ? 'rt-health-review'
                    : 'rt-health-cleared';

              return (
                <button
                  key={item.filter}
                  type="button"
                  aria-pressed={isActive}
                  title={item.shortHint}
                  className={`rt-health-btn ${toneClass} ${isActive ? 'rt-health-btn-active' : ''}`}
                  onClick={() => setStatusFilter(isActive ? 'ALL' : item.filter)}
                >
                  <div className="rt-health-top">
                    <span className="rt-health-label">
                      <span className="rt-health-icon" aria-hidden="true">
                        {item.filter === 'QUARANTINED' && (
                          <svg width="14" height="14" viewBox="0 0 16 16" fill="none">
                            <path d="M8 1.5L13.5 3.7V7.6C13.5 11.1 11.1 13.7 8 14.5C4.9 13.7 2.5 11.1 2.5 7.6V3.7L8 1.5Z" stroke="currentColor" strokeWidth="1.4" />
                            <path d="M5.8 5.8L10.2 10.2" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" />
                          </svg>
                        )}
                        {item.filter === 'AT_RISK' && (
                          <svg width="14" height="14" viewBox="0 0 16 16" fill="none">
                            <circle cx="8" cy="8" r="6" stroke="currentColor" strokeWidth="1.4" />
                            <path d="M8 5V8.4M8 10.8V11" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" />
                          </svg>
                        )}
                        {item.filter === 'CLEARED' && (
                          <svg width="14" height="14" viewBox="0 0 16 16" fill="none">
                            <circle cx="8" cy="8" r="6" stroke="currentColor" strokeWidth="1.4" />
                            <path d="M5.4 8.2L7.2 10L10.8 6.2" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
                          </svg>
                        )}
                      </span>
                      <span>{item.label}</span>
                    </span>
                    <span className="rt-health-count">{count}</span>
                  </div>
                  <div className="rt-health-meter" aria-hidden="true">
                    <span className="rt-health-fill" style={{ width: `${count === 0 ? 0 : Math.max(8, pct)}%` }} />
                  </div>
                  <span className="rt-health-meta">{pct}% of portfolio</span>
                </button>
              );
            })}
          </div>
        </section>

        <SecurityOverviewBar
          findings={packageFindings}
          advisories={advisories}
          lots={dataset.lots}
          packageIdentities={packageIdentities}
          selectedSeverity={severityFilter}
          onSelectSeverity={onChangeSeverityFilter}
          onInspectFinding={onInspectFinding}
          onOpenSecurityWorkspace={() => onOpenSecurityInbox()}
          onOpenSbomImport={onOpenSbomImport}
          vulnerabilityPolicyCorrupt={vulnerabilityPolicyCorrupt}
          showPreviewList
        />

        <div className="rt-ops-toolbar">
          <div className="rt-actions" style={{ gap: 8 }}>
          <button
            type="button"
            className={`rt-filter-pill ${statusFilter === 'ALL' ? 'rt-filter-pill-active' : ''}`}
            onClick={() => setStatusFilter('ALL')}
          >
            All ({statusCounts.ALL})
          </button>
          <span
            className={`rt-badge ${
              vulnerabilityPolicyCorrupt
                ? 'rt-badge-QUARANTINED'
                : vulnerabilityPolicy?.mode === 'ENFORCE_POLICY'
                  ? 'rt-badge-AT_RISK'
                  : 'rt-badge-NEUTRAL'
            }`}
          >
            {vulnerabilityPolicyCorrupt
              ? 'Policy error · Fail closed'
              : vulnerabilityPolicy?.mode === 'ENFORCE_POLICY'
                ? 'Gate: Blocking active'
                : 'Gate: Advisory warning'}
          </span>
          {severityFilter !== 'ALL' && (
            <button
              type="button"
              className="rt-filter-pill rt-filter-pill-active"
              onClick={() => onChangeSeverityFilter('ALL')}
              title="Clear active security severity filter"
            >
              Severity: {formatVulnerabilitySeverity(severityFilter)} ×
            </button>
          )}
        </div>

        <div className="rt-actions" style={{ flex: '1 1 280px', justifyContent: 'flex-end' }}>
          <div className="rt-search-wrap">
            <span className="rt-search-icon" aria-hidden="true">
              <svg width="14" height="14" viewBox="0 0 16 16" fill="none">
                <circle cx="7" cy="7" r="5" stroke="currentColor" strokeWidth="1.5" />
                <path d="M11 11L14.5 14.5" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" />
              </svg>
            </span>
            <input
              ref={searchInputRef}
              className="rt-search-input"
              placeholder="Filter packages or services"
              aria-label="Filter package releases"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
            />
            <button
              type="button"
              className="rt-kbd-btn"
              onClick={onOpenCommandPalette}
              title="Open command palette (Ctrl+K or Cmd+K)"
            >
              Ctrl+K
            </button>
          </div>
        </div>
        </div>
      </div>

      <div className="rt-master-detail">
        {/* MASTER LIST */}
        <section className="rt-sheet" aria-label="Package releases list">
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

          {visibleLots.length === 0 ? (
            <div style={{ padding: 28, textAlign: 'center', color: 'var(--rt-ink-subtle)', fontSize: 13, display: 'grid', gap: 10, justifyItems: 'center' }}>
              <span>No releases match the current filter.</span>
              {(statusFilter !== 'ALL' || searchQuery.trim().length > 0) && (
                <button
                  type="button"
                  className="rt-btn rt-btn-compact"
                  onClick={() => {
                    setStatusFilter('ALL');
                    setSearchQuery('');
                  }}
                >
                  Show all releases
                </button>
              )}
            </div>
          ) : (
            <div className="rt-table-scroll" tabIndex={0} role="region" aria-label="Tracked package releases">
              <table className="rt-table">
                <thead>
                  <tr>
                    <th scope="col" style={{ width: 32 }}>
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
                        Package release {sortField === 'NAME' ? (sortAsc ? '↑' : '↓') : ''}
                      </button>
                    </th>
                    <th scope="col" aria-sort={sortField === 'STATUS' ? (sortAsc ? 'ascending' : 'descending') : 'none'}>
                      <button type="button" className="rt-sort-btn" onClick={() => toggleSort('STATUS')}>
                        Status {sortField === 'STATUS' ? (sortAsc ? '↑' : '↓') : ''}
                      </button>
                    </th>
                    <th scope="col" aria-sort={sortField === 'SERVICES' ? (sortAsc ? 'ascending' : 'descending') : 'none'}>
                      <button type="button" className="rt-sort-btn" onClick={() => toggleSort('SERVICES')}>
                        Services &amp; issues {sortField === 'SERVICES' ? (sortAsc ? '↑' : '↓') : ''}
                      </button>
                    </th>
                    <th scope="col">Jira &amp; owner</th>
                  </tr>
                </thead>
                <tbody>
                  {visibleLots.map((lot) => {
                    const idRec = identityByLotId.get(lot.id);
                    const sup = supplierById.get(lot.supplierId);
                    const pkgName = formatPackageDisplayName(lot, idRec);
                    const reg = formatPackageRegistryLabel(idRec, sup);
                    const ver = formatSourceVerification(idRec);
                    const servicesCount = dataset.assemblies.filter((a) => a.lotIds.includes(lot.id)).length;
                    const lotFindings = findingsByLotId.get(lot.id) ?? [];
                    const openCves = lotFindings.filter(
                      (f) => f.applicabilityStatus === 'AFFECTED' || f.applicabilityStatus === 'UNKNOWN',
                    ).length;
                    const linked = linkedJiraByLotId.get(lot.id) ?? [];
                    const isSelected = currentLot?.id === lot.id;

                    return (
                      <tr
                        key={lot.id}
                        className={`rt-row-clickable ${isSelected ? 'rt-row-selected' : ''}`}
                        aria-selected={isSelected}
                        onClick={() => onSelectLot(lot.id)}
                      >
                        <td onClick={(e) => e.stopPropagation()}>
                          <input
                            type="checkbox"
                            aria-label={`Select ${pkgName}`}
                            checked={checkedIds.includes(lot.id)}
                            disabled={!checkedIds.includes(lot.id) && checkedIds.length >= MAX_BULK_HOLD_SELECTION}
                            onChange={() => {
                              setBulkCapHit(false);
                              setCheckedIds((prev) => toggleBoundedBulkSelection(prev, lot.id));
                            }}
                          />
                        </td>
                        <td>
                          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                            <span className="rt-dot" style={{ background: STATUS_DOT[lot.status] }} />
                            <button
                              type="button"
                              className="rt-link-btn"
                              style={{ color: 'var(--rt-ink)', fontWeight: isSelected ? 600 : 500 }}
                              onClick={(e) => {
                                e.stopPropagation();
                                onSelectLot(lot.id);
                              }}
                            >
                              {pkgName}
                            </button>
                          </div>
                          <div style={{ fontSize: 12, color: 'var(--rt-ink-muted)', marginTop: 2, paddingLeft: 15 }}>
                            {reg} · {ver.label}
                          </div>
                        </td>
                        <td>
                          <span className={`rt-badge rt-badge-${lot.status}`}>
                            {formatLotStatus(lot.status)}
                          </span>
                        </td>
                        <td style={{ fontSize: 12.5, color: 'var(--rt-ink-subtle)' }}>
                          <div>
                            {servicesCount > 0
                              ? `${servicesCount} ${servicesCount === 1 ? 'service' : 'services'}`
                              : 'No linked services'}
                          </div>
                          <div style={{ fontSize: 12, color: openCves > 0 ? 'var(--rt-danger-ink)' : 'var(--rt-ink-muted)', marginTop: 2 }}>
                            {openCves > 0
                              ? `${openCves} open security ${openCves === 1 ? 'issue' : 'issues'}`
                              : '0 open security issues'}
                          </div>
                        </td>
                        <td style={{ fontSize: 12.5, color: 'var(--rt-ink-subtle)' }}>
                          {linked.length > 0 ? (
                            <div>
                              <span className="rt-mono-chip">{linked[0].externalKey}</span>
                              <div style={{ fontSize: 12, marginTop: 2 }}>
                                {linked[0].ownerName ?? 'Unassigned'}
                              </div>
                            </div>
                          ) : (
                            <span style={{ fontSize: 12, color: 'var(--rt-ink-muted)' }}>Unlinked</span>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </section>

        {/* FOCUSED RELEASE DETAIL PANE */}
        {currentLot && (
          <aside className="rt-detail-pane rt-sheet" aria-label={`Release details for ${currentLotLabel}`}>
            {/* 1. Release Header & Primary Verdict Action */}
            <div className="rt-sheet-header">
              <div style={{ minWidth: 0 }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                  <h2 style={{ margin: 0, fontSize: 18, fontWeight: 600, color: 'var(--rt-ink)' }} title={currentLot.lotCode}>
                    {currentLotLabel}
                  </h2>
                  <span className={`rt-badge ${verdict.badgeClass}`}>{verdict.label}</span>
                </div>
                <div style={{ fontSize: 12.5, color: 'var(--rt-ink-subtle)', marginTop: 4 }}>
                  {currentRegistry} · {currentSourceVer.label}
                </div>
              </div>

              {confirmHoldStatus !== holdAction.targetStatus && (
                <button
                  type="button"
                  className={`rt-btn rt-btn-compact ${holdAction.tone === 'danger' ? 'rt-btn-subtle-danger' : 'rt-btn-subtle-success'}`}
                  disabled={busy}
                  onClick={() => setConfirmHoldStatus(holdAction.targetStatus)}
                >
                  {holdAction.label}
                </button>
              )}
            </div>

            {confirmHoldStatus === holdAction.targetStatus && (
              <div className="rt-sheet-section" style={{ borderTop: 'none', paddingBottom: 4 }}>
                <div className="rt-confirm-box" role="region" aria-label="Confirm release status change" style={{ display: 'grid', gap: 8 }}>
                  <span>
                    {holdAction.targetStatus === 'QUARANTINED'
                      ? `Place ${currentLotLabel} on hold? Linked Jira release checks will block until lifted.`
                      : currentOpenCount > 0
                        ? `Lift manual hold on ${currentLotLabel} even though ${currentOpenCount} open security issue(s) remain?`
                        : `Lift hold and mark ${currentLotLabel} cleared?`}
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

            {/* 2. Clearance Verdict & Active Blocker */}
            <div className={`rt-verdict-banner rt-verdict-${verdict.tone}`} role="status">
              <strong style={{ fontSize: 13.5 }}>{verdict.headline}</strong>
              <span style={{ fontSize: 12.5 }}>{verdict.blockerText}</span>
            </div>

            {/* 2B. C. Contextual Quick Actions */}
            <section className="rt-sheet-section" aria-label="Quick Actions">
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, marginBottom: 8 }}>
                <h3 className="rt-section-title" style={{ margin: 0 }}>Quick Actions</h3>
                <span style={{ fontSize: 12, color: 'var(--rt-ink-muted)' }}>{currentLotLabel}</span>
              </div>
              <div className="rt-quick-actions-grid">
                <button
                  type="button"
                  className="rt-quick-action-btn"
                  disabled={!blast}
                  title={blast ? 'Inspect upstream packages, downstream services, and Jira lineage' : 'Dependency graph unavailable'}
                  onClick={() => setShowGraphModal(true)}
                >
                  <span className="rt-quick-action-icon" aria-hidden="true">
                    <svg width="15" height="15" viewBox="0 0 16 16" fill="none">
                      <circle cx="3.5" cy="8" r="2" stroke="currentColor" strokeWidth="1.4" />
                      <circle cx="12.5" cy="4" r="2" stroke="currentColor" strokeWidth="1.4" />
                      <circle cx="12.5" cy="12" r="2" stroke="currentColor" strokeWidth="1.4" />
                      <path d="M5.4 7.2L10.6 4.8M5.4 8.8L10.6 11.2" stroke="currentColor" strokeWidth="1.4" />
                    </svg>
                  </span>
                  <span className="rt-quick-action-copy">
                    <strong>Dependency Graph</strong>
                    <span>{blast ? `${blast.graphNodes.length} linked records` : 'Graph unavailable'}</span>
                  </span>
                </button>

                <button
                  type="button"
                  className="rt-quick-action-btn"
                  disabled={!blast}
                  title={blast ? 'Compare response cost and downtime impact across scenarios' : 'Simulator unavailable'}
                  onClick={() => setShowSimulator(true)}
                >
                  <span className="rt-quick-action-icon" aria-hidden="true">
                    <svg width="15" height="15" viewBox="0 0 16 16" fill="none">
                      <path d="M2.5 12.5H13.5" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" />
                      <path d="M4.5 10V6.5M8 10V3.5M11.5 10V7.5" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" />
                    </svg>
                  </span>
                  <span className="rt-quick-action-copy">
                    <strong>Compare Response Options</strong>
                    <span>3 modeled paths</span>
                  </span>
                </button>

                <button
                  type="button"
                  className="rt-quick-action-btn"
                  disabled={busy || creatingTasks || !projectKey || projectKey === 'GLOBAL'}
                  title={
                    projectKey && projectKey !== 'GLOBAL'
                      ? `Create 3 follow-up remediation tasks in Jira project ${projectKey}`
                      : 'Requires an active Jira project context'
                  }
                  onClick={() => setConfirmTasks(true)}
                >
                  <span className="rt-quick-action-icon" aria-hidden="true">
                    <svg width="15" height="15" viewBox="0 0 16 16" fill="none">
                      <rect x="2.5" y="2.5" width="11" height="11" rx="2" stroke="currentColor" strokeWidth="1.4" />
                      <path d="M5.5 8H10.5M8 5.5V10.5" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" />
                    </svg>
                  </span>
                  <span className="rt-quick-action-copy">
                    <strong>{creatingTasks ? 'Creating tasks...' : 'Create Jira Task'}</strong>
                    <span>
                      {projectKey && projectKey !== 'GLOBAL'
                        ? `3 follow-up tasks in ${projectKey}`
                        : 'Requires Jira project'}
                    </span>
                  </span>
                </button>

                <button
                  type="button"
                  className="rt-quick-action-btn"
                  disabled={busy}
                  onClick={() => onOpenActivityLog(currentLot.lotCode)}
                >
                  <span className="rt-quick-action-icon" aria-hidden="true">
                    <svg width="15" height="15" viewBox="0 0 16 16" fill="none">
                      <circle cx="8" cy="8" r="5.5" stroke="currentColor" strokeWidth="1.4" />
                      <path d="M8 5V8.2L10.2 9.6" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" />
                    </svg>
                  </span>
                  <span className="rt-quick-action-copy">
                    <strong>View Audit Log</strong>
                    <span>
                      {currentAuditEvents.length} release {currentAuditEvents.length === 1 ? 'event' : 'events'}
                    </span>
                  </span>
                </button>
              </div>

              {confirmTasks && projectKey && projectKey !== 'GLOBAL' && (
                <div className="rt-confirm-box" role="region" aria-label="Confirm creating Jira remediation tasks" style={{ marginTop: 10 }}>
                  <span>
                    Create 3 follow-up Jira tasks in <strong>{projectKey}</strong> for <strong>{currentLotLabel}</strong>?
                  </span>
                  <div className="rt-actions">
                    <button
                      type="button"
                      className="rt-btn rt-btn-compact rt-btn-primary"
                      disabled={busy || creatingTasks}
                      onClick={() => {
                        setConfirmTasks(false);
                        setCreatingTasks(true);
                        void onSpawnTasks().finally(() => setCreatingTasks(false));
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
              )}
            </section>

            {/* 3. Affected Services & Deployment Exposure */}
            <div className="rt-sheet-section" style={{ borderTop: 'none', marginTop: 4 }}>
              <h3 className="rt-section-title">Affected services</h3>
              {blast && blast.affectedAssemblies.length > 0 ? (
                <div style={{ display: 'grid', gap: 6 }}>
                  <div style={{ fontSize: 13, color: 'var(--rt-ink)' }}>
                    {blast.affectedAssemblies.map((a) => `${a.name} (${formatStandard(a.regulatedStandard)})`).join(' · ')}
                  </div>
                  <div style={{ fontSize: 12.5, color: 'var(--rt-ink-subtle)', fontVariantNumeric: 'tabular-nums' }}>
                    {blast.unitsAtRisk === 1 && currentLot.unitCount === 1 && currentLot.unitCostUsd === 1
                      ? '1 tracked deployment (default estimate)'
                      : `${blast.unitsAtRisk.toLocaleString()} ${blast.unitsAtRisk === 1 ? 'deployment' : 'deployments'}`}{' '}
                    · Modeled ${blast.dailySlaExposureUsd.toLocaleString()}/day downtime risk
                  </div>
                </div>
              ) : (
                <p style={{ margin: 0, fontSize: 13, color: 'var(--rt-ink-subtle)' }}>
                  {formatTrackedDeployments(currentLot.unitCount, currentLot.unitCostUsd)} with no downstream service links recorded yet.
                </p>
              )}

              {siblingExposed.length > 0 && (
                <div style={{ marginTop: 12 }}>
                  {confirmRelatedHold && unquarantinedSiblingIds.length > 0 ? (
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
                  ) : (
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 8, fontSize: 12.5, color: 'var(--rt-ink-subtle)' }}>
                      <span>
                        Related:{' '}
                        {siblingExposed.slice(0, 2).map((s) => {
                          const sLot = dataset.lots.find((l) => l.id === s.lotId);
                          const name = sLot ? formatPackageDisplayName(sLot, identityByLotId.get(sLot.id)) : s.lotCode;
                          return formatCorrelationMatchText(s, name);
                        }).join(' · ')}
                      </span>
                      {unquarantinedSiblingIds.length > 0 && (
                        <button
                          type="button"
                          className="rt-btn rt-btn-compact rt-btn-subtle-danger"
                          disabled={busy}
                          onClick={() => setConfirmRelatedHold(true)}
                        >
                          Hold related ({unquarantinedSiblingIds.length})
                        </button>
                      )}
                    </div>
                  )}
                </div>
              )}
            </div>

            {/* 4. Security Findings for This Release */}
            <div className="rt-sheet-section">
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, marginBottom: 8 }}>
                <h3 className="rt-section-title" style={{ margin: 0 }}>
                  Security findings ({currentFindings.length})
                </h3>
                <button
                  type="button"
                  className="rt-link-btn"
                  style={{ fontSize: 12.5 }}
                  onClick={() => onOpenSecurityInbox(currentLot.lotCode)}
                >
                  {currentFindings.length > 0 ? 'Triage in Security & Policy' : 'View gate policy'}
                </button>
              </div>
              {currentFindings.length === 0 ? (
                <p style={{ margin: 0, fontSize: 12.5, color: 'var(--rt-ink-muted)' }}>
                  No recorded CVE findings for this package. Zero findings does not guarantee absence of vulnerabilities unless a CycloneDX SBOM with advisories was imported.
                </p>
              ) : (
                <div>
                  {currentFindings.slice(0, 4).map((finding) => {
                    const adv = advisoryById.get(finding.advisoryId);
                    const sev = adv?.primarySeverity ?? 'UNKNOWN';
                    return (
                      <div key={finding.id} className="rt-finding-item">
                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                          <span className="rt-mono-chip">{adv?.primaryId ?? finding.advisoryId}</span>
                          <span style={{ fontSize: 12, fontWeight: 600, color: 'var(--rt-ink)' }}>
                            {formatVulnerabilitySeverity(sev)} · {describeApplicabilityPlain(finding.applicabilityStatus)}
                          </span>
                        </div>
                        <div style={{ fontSize: 12, color: 'var(--rt-ink-subtle)' }}>
                          {finding.fixedVersion && finding.fixProvenance === 'VERIFIED_ADVISORY_FIELD'
                            ? `Verified fix: ${finding.fixedVersion}`
                            : finding.recommendedUpgrade
                              ? `Team note (unverified): ${finding.recommendedUpgrade}`
                              : 'No verified fix version recorded'}
                        </div>
                      </div>
                    );
                  })}
                  {currentFindings.length > 4 && (
                    <div style={{ fontSize: 12, color: 'var(--rt-ink-muted)', marginTop: 6 }}>
                      + {currentFindings.length - 4} more finding(s) in Security &amp; Policy
                    </div>
                  )}
                </div>
              )}
            </div>

            {/* 5. Responsible Owner & Jira Actions */}
            <div className="rt-sheet-section">
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, marginBottom: 8 }}>
                <h3 className="rt-section-title" style={{ margin: 0 }}>Owner &amp; Jira gate</h3>
                <button
                  type="button"
                  className="rt-link-btn"
                  style={{ fontSize: 12.5 }}
                  aria-expanded={showOwnerTools}
                  onClick={() => setShowOwnerTools((prev) => !prev)}
                >
                  {showOwnerTools ? 'Hide Jira actions' : 'Manage owner & Jira'}
                </button>
              </div>

              {activeIssue ? (
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 8, fontSize: 13 }}>
                  <div>
                    <span className="rt-mono-chip">{activeIssue.externalKey}</span>{' '}
                    <span style={{ color: 'var(--rt-ink-subtle)', fontSize: 12 }}>({activeIssue.status ?? 'Linked'})</span>
                    {' · '}
                    <strong style={{ color: 'var(--rt-ink)' }}>{activeIssue.ownerName ?? 'Unassigned'}</strong>
                  </div>
                  <button
                    type="button"
                    className="rt-link-btn"
                    style={{ fontSize: 12.5 }}
                    onClick={() => void onOpenSafeUrl(`/browse/${activeIssue.externalKey}`)}
                  >
                    Open {activeIssue.externalKey}
                  </button>
                </div>
              ) : (
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 8, fontSize: 13, color: 'var(--rt-ink-subtle)' }}>
                  <span>No Jira work item linked to this release yet.</span>
                  <button
                    type="button"
                    className="rt-link-btn"
                    style={{ fontSize: 12.5 }}
                    onClick={() => {
                      setShowOwnerTools(true);
                      if (projectKey && !scannedIssues) {
                        void handleScanIssues();
                      }
                    }}
                  >
                    Connect Jira issue
                  </button>
                </div>
              )}

              {showOwnerTools && (
                <div style={{ marginTop: 12, paddingTop: 12, borderTop: '1px solid var(--rt-border)', display: 'grid', gap: 12 }}>
                  {currentLinkedIssues.length > 1 && (
                    <select
                      className="rt-select"
                      aria-label="Target Jira Issue"
                      value={activeIssue?.externalKey ?? ''}
                      onChange={(e) => setTargetIssueKey(e.target.value)}
                    >
                      {currentLinkedIssues.map((iss) => (
                        <option key={iss.externalKey} value={iss.externalKey}>
                          {iss.externalKey} ({iss.ownerName ?? 'Unassigned'})
                        </option>
                      ))}
                    </select>
                  )}

                  {activeIssue && twg.rankedSmes.length > 0 && (
                    <div style={{ display: 'grid', gap: 6 }}>
                      <div className="rt-prop-label">Assign lead on {activeIssue.externalKey}</div>
                      <div className="rt-actions" style={{ gap: 6 }}>
                        {twg.rankedSmes.slice(0, 3).map((sme) => (
                          <button
                            key={sme.accountId}
                            type="button"
                            className="rt-btn rt-btn-compact"
                            disabled={busy}
                            title={`${sme.teamName} — ${sme.rationale}`}
                            onClick={() => void onAssignSme(sme.accountId, sme.displayName, sme.rationale, activeIssue.externalKey)}
                          >
                            Assign {sme.displayName} ({sme.suitabilityScore}/100 · {sme.activeJiraCount} open)
                          </button>
                        ))}
                      </div>
                    </div>
                  )}

                  <div className="rt-actions" style={{ gap: 8 }}>
                    {projectKey && (
                      <button
                        type="button"
                        className="rt-btn rt-btn-compact"
                        disabled={scanningIssues || busy}
                        onClick={() => void handleScanIssues()}
                      >
                        {scanningIssues ? 'Searching Jira...' : `Find ${projectKey} issues to link`}
                      </button>
                    )}
                    {projectKey && !confirmTasks && (
                      <button
                        type="button"
                        className="rt-btn rt-btn-compact"
                        disabled={busy}
                        onClick={() => setConfirmTasks(true)}
                      >
                        Create 3 follow-up tasks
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

                  {confirmTasks && projectKey && (
                    <div className="rt-confirm-box" role="region" aria-label="Confirm creating Jira remediation tasks">
                      <span>
                        Create 3 follow-up Jira tasks in <strong>{projectKey}</strong> for <strong>{currentLotLabel}</strong>?
                      </span>
                      <div className="rt-actions">
                        <button
                          type="button"
                          className="rt-btn rt-btn-compact rt-btn-primary"
                          disabled={busy}
                          onClick={() => {
                            setConfirmTasks(false);
                            void onSpawnTasks();
                          }}
                        >
                          Confirm &amp; create 3 tasks
                        </button>
                        <button
                          type="button"
                          className="rt-btn rt-btn-compact"
                          disabled={busy}
                          onClick={() => setConfirmTasks(false)}
                        >
                          Cancel
                        </button>
                      </div>
                    </div>
                  )}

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
                              <span className="rt-mono-chip">{iss.key}</span>{' '}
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
            </div>

            {/* 6. Release activity & technical details */}
            <button
              type="button"
              className="rt-disclosure-toggle"
              aria-expanded={showReleaseActivity}
              onClick={() => setShowReleaseActivity((prev) => !prev)}
            >
              <span>Release activity ({currentAuditEvents.length})</span>
              <span style={{ fontSize: 12, fontWeight: 500, color: 'var(--rt-ink-muted)' }}>
                {showReleaseActivity ? 'Hide' : 'Show'}
              </span>
            </button>
            {showReleaseActivity && (
              <div style={{ padding: '12px 20px 16px', borderTop: '1px solid var(--rt-border)', display: 'grid', gap: 8 }}>
                {currentAuditEvents.length === 0 ? (
                  <p style={{ margin: 0, fontSize: 12.5, color: 'var(--rt-ink-muted)' }}>
                    No release-specific audit entries in the loaded window.
                  </p>
                ) : (
                  currentAuditEvents.slice(0, 5).map((evt) => (
                    <div key={evt.id} style={{ fontSize: 12.5, borderTop: '1px solid var(--rt-border)', paddingTop: 6 }}>
                      <div style={{ fontWeight: 500, color: 'var(--rt-ink)' }}>
                        {formatAuditAction(evt.action_type)} · <span style={{ color: 'var(--rt-ink-muted)', fontWeight: 400 }}>{formatFriendlyTimestamp(evt.created_at)}</span>
                      </div>
                      <div style={{ color: 'var(--rt-ink-subtle)', marginTop: 2 }}>{evt.detail}</div>
                    </div>
                  ))
                )}
                <button
                  type="button"
                  className="rt-link-btn"
                  style={{ fontSize: 12.5 }}
                  onClick={() => onOpenActivityLog(currentLot.lotCode)}
                >
                  Open full Activity &amp; Setup log
                </button>
              </div>
            )}

            <div className="rt-sheet-section">
              <TechnicalDetailsDisclosure
                lotCode={currentLot.lotCode}
                identity={currentIdentity}
                sbomRefs={sbomComponents.filter((c) => c.lotId === currentLot.id)}
                sbomsById={sbomsById}
                observedLinkCount={edgeEvidence.filter((ev) => ev.sourceId === currentLot.id || ev.targetId === currentLot.id).length}
              />
            </div>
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
                  Dependency lineage — {currentLotLabel}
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
                  Compare response options — {currentLotLabel}
                </h2>
                <p className="rt-subtitle" style={{ margin: '2px 0 0' }}>
                  Compare estimated cost and service downtime trade-offs before confirming a quarantine or patch.
                </p>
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
              targetLotCode={currentLot.lotCode}
              targetLotLabel={currentLotLabel}
              delayDays={delayDays}
              onDelayDaysChange={onDelayDaysChange}
              scopePct={scopePct}
              onScopePctChange={onScopePctChange}
              simulation={simulation}
              comparisons={comparisons}
              telemetry={telemetry}
              busy={busy}
              onSimulate={onSimulate}
            />
          </div>
        </div>
      )}
    </div>
  );
};
